import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

import { afterAll, describe, expect, it } from 'vitest'

import { AuditJournal, GENESIS_HASH, type AuditRecord } from '../../src/index.js'

/** Independent canonicalization: sorted keys, undefined omitted. */
function canonical(value: unknown): string {
  if (value === undefined) return 'null'
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  const record = value as Record<string, unknown>
  const keys = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort()
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonical(record[key])}`).join(',')}}`
}

function sha256(input: string): string {
  return createHash('sha256').update(input).digest('hex')
}

/** Recompute a record's hash the way the journal is documented to. */
function expectedHash(record: AuditRecord): string {
  const { hash: _hash, ...rest } = record
  return sha256(record.prevHash + canonical(rest))
}

const tempDirs: string[] = []

afterAll(async () => {
  await Promise.all(tempDirs.map((dir) => rm(dir, { recursive: true, force: true })))
})

async function tempFile(name = 'audit.jsonl'): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'toolgate-audit-'))
  tempDirs.push(dir)
  return join(dir, name)
}

describe('AuditJournal — chain linking', () => {
  it('fills in seq, ts, prevHash and hash for the first record', async () => {
    const journal = new AuditJournal({ now: () => 1_000 })
    const record = await journal.record({ tool: 'fs.read', outcome: 'executed' })
    expect(record.seq).toBe(1)
    expect(record.ts).toBe(1_000)
    expect(record.prevHash).toBe(GENESIS_HASH)
    expect(record.prevHash).toBe('0'.repeat(64))
    expect(record.hash).toMatch(/^[0-9a-f]{64}$/)
    expect(record.hash).toBe(expectedHash(record))
  })

  it('links three records and matches manually recomputed hashes', async () => {
    const journal = new AuditJournal({ now: () => 5_000 })
    const first = await journal.record({
      tool: 'fs.read',
      callId: 'c1',
      outcome: 'executed',
      durationMs: 3,
    })
    const second = await journal.record({
      tool: 'shell.exec',
      callId: 'c2',
      outcome: 'denied',
      ruleId: 'no-shell',
      error: 'matched rule "no-shell"',
      durationMs: 0,
    })
    const third = await journal.record({
      tool: 'http.fetch',
      outcome: 'egress_denied',
      error: 'blocked host',
    })

    let previous = GENESIS_HASH
    for (const record of [first, second, third]) {
      expect(record.prevHash).toBe(previous)
      expect(record.hash).toBe(expectedHash(record))
      previous = record.hash
    }
    expect(second.seq).toBe(2)
    expect(third.seq).toBe(3)
    expect(journal.chain.map((record) => record.seq)).toEqual([1, 2, 3])
  })

  it('returns copies from the chain getter', async () => {
    const journal = new AuditJournal()
    await journal.record({ tool: 'fs.read', outcome: 'executed' })
    const chain = journal.chain
    chain[0]!.tool = 'tampered'
    expect(journal.chain[0]!.tool).toBe('fs.read')
  })

  it('verifies a valid in-memory chain', async () => {
    const journal = new AuditJournal()
    await journal.record({ tool: 'fs.read', outcome: 'executed' })
    await journal.record({ tool: 'fs.write', outcome: 'denied', ruleId: 'ro' })
    await expect(journal.verify()).resolves.toEqual({ valid: true, records: 2 })
  })

  it('verifies an empty chain as valid', async () => {
    const journal = new AuditJournal()
    await expect(journal.verify()).resolves.toEqual({ valid: true, records: 0 })
  })

  it('is deterministic across key insertion order and undefined fields', async () => {
    const left = new AuditJournal({ now: () => 1 })
    const right = new AuditJournal({ now: () => 1 })
    const base = { tool: 'fs.read', outcome: 'executed' as const, durationMs: 7 }
    const leftRecord = await left.record({ ...base, ruleId: undefined, callId: undefined })
    const rightRecord = await right.record({
      durationMs: 7,
      outcome: 'executed',
      tool: 'fs.read',
    })
    expect(leftRecord.hash).toBe(rightRecord.hash)
    expect(leftRecord.prevHash).toBe(rightRecord.prevHash)
  })
})

describe('AuditJournal — persistence and tamper detection', () => {
  it('round-trips records through a JSONL file', async () => {
    const file = await tempFile()
    const journal = new AuditJournal({ file, now: () => 42 })
    await journal.record({ tool: 'fs.read', callId: 'c1', outcome: 'executed', durationMs: 5 })
    await journal.record({
      tool: 'http.fetch',
      callId: 'c2',
      outcome: 'egress_denied',
      error: 'blocked',
    })
    await journal.flush()

    const reloaded = new AuditJournal({ file })
    const records = await reloaded.load()
    expect(records).toEqual(journal.chain)
    await expect(reloaded.verify()).resolves.toEqual({ valid: true, records: 2 })
  })

  it('creates parent directories on flush', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'toolgate-audit-'))
    tempDirs.push(dir)
    const file = join(dir, 'nested', 'deeper', 'audit.jsonl')
    const journal = new AuditJournal({ file })
    await journal.record({ tool: 'fs.read', outcome: 'executed' })
    await journal.flush()
    const text = await readFile(file, 'utf8')
    expect(text.trim()).not.toBe('')
  })

  it('appends only unwritten records on repeated flushes', async () => {
    const file = await tempFile()
    const journal = new AuditJournal({ file, now: () => 1 })
    await journal.record({ tool: 'a', outcome: 'executed' })
    await journal.flush()
    await journal.record({ tool: 'b', outcome: 'executed' })
    await journal.record({ tool: 'c', outcome: 'executed' })
    await journal.flush()
    await journal.flush()
    const text = await readFile(file, 'utf8')
    expect(text.trim().split('\n')).toHaveLength(3)
    const reloaded = new AuditJournal({ file })
    await expect(reloaded.verify()).resolves.toEqual({ valid: true, records: 3 })
  })

  it('load returns [] for a missing file', async () => {
    const journal = new AuditJournal({ file: join(tmpdir(), 'toolgate-does-not-exist.jsonl') })
    await expect(journal.load()).resolves.toEqual([])
    await expect(journal.verify()).resolves.toEqual({ valid: true, records: 0 })
  })

  it('load returns [] when no file is configured', async () => {
    const journal = new AuditJournal()
    await expect(journal.load()).resolves.toEqual([])
  })

  it('detects a tampered record field in the file', async () => {
    const file = await tempFile()
    const journal = new AuditJournal({ file, now: () => 10 })
    await journal.record({ tool: 'fs.read', outcome: 'executed' })
    await journal.record({ tool: 'fs.write', outcome: 'executed' })
    await journal.record({ tool: 'shell.exec', outcome: 'executed' })
    await journal.flush()

    // Tamper a copy of the file: flip one field of record 2.
    const lines = (await readFile(file, 'utf8')).trim().split('\n')
    const tampered = JSON.parse(lines[1] as string) as AuditRecord
    tampered.tool = 'fs.read-tampered'
    lines[1] = JSON.stringify(tampered)
    const tamperedFile = join(dirname(file), 'tampered.jsonl')
    await writeFile(tamperedFile, lines.join('\n') + '\n', 'utf8')

    const verifier = new AuditJournal({ file: tamperedFile })
    await expect(verifier.verify()).resolves.toEqual({ valid: false, firstBadSeq: 2, records: 3 })
  })

  it('detects a tampered hash field', async () => {
    const file = await tempFile()
    const journal = new AuditJournal({ file })
    await journal.record({ tool: 'fs.read', outcome: 'executed' })
    await journal.flush()
    const lines = (await readFile(file, 'utf8')).trim().split('\n')
    const tampered = JSON.parse(lines[0] as string) as AuditRecord
    tampered.hash = 'f'.repeat(64)
    lines[0] = JSON.stringify(tampered)
    await writeFile(file, lines.join('\n') + '\n', 'utf8')
    const verifier = new AuditJournal({ file })
    const result = await verifier.verify()
    expect(result.valid).toBe(false)
    expect(result.firstBadSeq).toBe(1)
  })

  it('detects a deleted middle record (broken link)', async () => {
    const file = await tempFile()
    const journal = new AuditJournal({ file })
    for (let i = 0; i < 3; i++) {
      await journal.record({ tool: `t${i}`, outcome: 'executed' })
    }
    await journal.flush()
    const lines = (await readFile(file, 'utf8')).trim().split('\n')
    lines.splice(1, 1) // delete record 2
    await writeFile(file, lines.join('\n') + '\n', 'utf8')
    const verifier = new AuditJournal({ file })
    await expect(verifier.verify()).resolves.toEqual({ valid: false, firstBadSeq: 3, records: 2 })
  })

  it('detects a corrupted (unparseable) line', async () => {
    const file = await tempFile()
    const journal = new AuditJournal({ file })
    await journal.record({ tool: 'a', outcome: 'executed' })
    await journal.record({ tool: 'b', outcome: 'executed' })
    await journal.flush()
    const lines = (await readFile(file, 'utf8')).trim().split('\n')
    lines[1] = '{not json'
    await writeFile(file, lines.join('\n') + '\n', 'utf8')
    const verifier = new AuditJournal({ file })
    await expect(verifier.verify()).resolves.toEqual({ valid: false, firstBadSeq: 2, records: 1 })
  })

  it('load() throws on malformed lines (strict reader)', async () => {
    const file = await tempFile()
    const journal = new AuditJournal({ file })
    await journal.record({ tool: 'a', outcome: 'executed' })
    await journal.flush()
    await writeFile(file, '{not json}\n', 'utf8')
    const strict = new AuditJournal({ file })
    await expect(strict.load()).rejects.toThrow(/malformed/)
  })
})
