/**
 * Tamper-evident audit journal with a SHA-256 hash chain.
 *
 * Every record links to its predecessor: `hash = sha256(prevHash +
 * canonicalJson(recordWithoutHash))` (full 64 hex characters — truncation
 * would trade collision resistance for nothing). The chain starts from a
 * genesis `prevHash` of `'0'.repeat(64)`. Records are held in memory and
 * appended to a JSONL file on `flush()`; `verify()` recomputes the chain
 * from the durable file (when configured) and reports the first record that
 * no longer links or hashes correctly.
 *
 * @module
 */

import { createHash } from 'node:crypto'
import { appendFile, mkdir, readFile } from 'node:fs/promises'
import { dirname } from 'node:path'

import type { GateOutcome } from './types.js'

/** One immutable line in the audit chain. */
export interface AuditRecord {
  /** 1-based position in the chain. */
  seq: number
  /** Wall-clock timestamp (`now()`). */
  ts: number
  /** Tool that was called. */
  tool: string
  /** Call id, when known. */
  callId?: string
  /** Terminal outcome of the gated call. */
  outcome: GateOutcome
  /** Policy rule that drove the decision, when applicable. */
  ruleId?: string
  /** Error/reason text for failed outcomes. */
  error?: string
  /** Wall-clock duration of the gated execution. */
  durationMs?: number
  /** Hash of the previous record (genesis: 64 zeros). */
  prevHash: string
  /** SHA-256 of `prevHash + canonicalJson(record minus hash)`, 64 hex chars. */
  hash: string
}

/** Input to {@link AuditJournal.record} — everything except chain metadata. */
export type AuditEntryInput = Omit<AuditRecord, 'seq' | 'ts' | 'prevHash' | 'hash'>

/** Options for {@link AuditJournal}. */
export interface AuditJournalOptions {
  /** JSONL file used by `flush`, `load` and `verify`. */
  file?: string
  /** Injectable clock (milliseconds). Default: `Date.now`. */
  now?: () => number
}

/** Result of {@link AuditJournal.verify}. */
export interface VerifyResult {
  /** Whether the whole chain re-verifies. */
  valid: boolean
  /** Sequence number of the first record that failed (absent when valid). */
  firstBadSeq?: number
  /** Number of records inspected. */
  records: number
}

/** Genesis `prevHash` for the first record. */
export const GENESIS_HASH = '0'.repeat(64)

/**
 * Canonical JSON: object keys sorted recursively, `undefined` values omitted,
 * arrays order-preserving. Two logically equal entries always hash equal.
 */
function canonicalJson(value: unknown): string {
  if (value === undefined) return 'null'
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(',')}]`
  const record = value as Record<string, unknown>
  const keys = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort()
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(',')}}`
}

/**
 * Append-only audit journal.
 *
 * `record()` only mutates the in-memory chain; call `flush()` to persist new
 * records to the JSONL file (append mode, parent directories created). This
 * buffering is deliberate — audit writes never sit on the hot path of a tool
 * call; flush after each `execute` or at session boundaries depending on
 * your durability needs (documented in the README).
 */
export class AuditJournal {
  private readonly file: string | undefined
  private readonly now: () => number
  private readonly chainRecords: AuditRecord[] = []
  private writtenCount = 0

  constructor(options: AuditJournalOptions = {}) {
    this.file = options.file
    this.now = options.now ?? Date.now
  }

  /**
   * Append one record to the in-memory chain.
   *
   * @returns the stored record with `seq`, `ts`, `prevHash` and `hash` filled in
   */
  async record(entry: AuditEntryInput): Promise<AuditRecord> {
    const previous =
      this.chainRecords.length > 0
        ? (this.chainRecords[this.chainRecords.length - 1] as AuditRecord).hash
        : GENESIS_HASH
    const record: AuditRecord = {
      seq: this.chainRecords.length + 1,
      ts: this.now(),
      tool: entry.tool,
      callId: entry.callId,
      outcome: entry.outcome,
      ruleId: entry.ruleId,
      error: entry.error,
      durationMs: entry.durationMs,
      prevHash: previous,
      hash: '',
    }
    record.hash = computeHash(record)
    this.chainRecords.push(record)
    return { ...record }
  }

  /**
   * Read records from the JSONL file (empty array when the file is absent).
   * Malformed lines throw — `verify()` is the lenient, tamper-reporting path.
   */
  async load(): Promise<AuditRecord[]> {
    if (this.file === undefined) return []
    let text: string
    try {
      text = await readFile(this.file, 'utf8')
    } catch {
      return []
    }
    const records: AuditRecord[] = []
    const lines = text.split('\n')
    for (const line of lines) {
      if (line.trim() === '') continue
      let parsed: unknown
      try {
        parsed = JSON.parse(line)
      } catch {
        throw new Error(`malformed audit record at seq ${records.length + 1}`)
      }
      if (!isAuditRecord(parsed)) {
        throw new Error(`malformed audit record at seq ${records.length + 1}`)
      }
      records.push(parsed)
    }
    return records
  }

  /**
   * Recompute the hash chain and report the first bad link.
   *
   * When a file is configured, the file's records are verified (that is the
   * durable copy an attacker would tamper with); otherwise the in-memory
   * chain is verified. A missing file verifies as an empty (valid) chain.
   * Unparseable or structurally invalid lines make the chain invalid at that
   * position — unlike `load()`, `verify()` never throws on bad input.
   */
  async verify(): Promise<VerifyResult> {
    let records: AuditRecord[]
    if (this.file === undefined) {
      records = [...this.chainRecords]
    } else {
      const loaded = await this.loadTolerant()
      if (!loaded.ok) {
        return { valid: false, firstBadSeq: loaded.firstBadSeq, records: loaded.records }
      }
      records = loaded.records
    }
    let previous = GENESIS_HASH
    for (const record of records) {
      if (record.prevHash !== previous || record.hash !== computeHash(record)) {
        return { valid: false, firstBadSeq: record.seq, records: records.length }
      }
      previous = record.hash
    }
    return { valid: true, records: records.length }
  }

  /**
   * Read the JSONL file without throwing on bad lines; the first malformed
   * line aborts reading and is reported by its 1-based position.
   */
  private async loadTolerant(): Promise<
    { ok: true; records: AuditRecord[] } | { ok: false; firstBadSeq: number; records: number }
  > {
    let text: string
    try {
      text = await readFile(this.file as string, 'utf8')
    } catch {
      return { ok: true, records: [] }
    }
    const records: AuditRecord[] = []
    for (const line of text.split('\n')) {
      if (line.trim() === '') continue
      const seq = records.length + 1
      let parsed: unknown
      try {
        parsed = JSON.parse(line)
      } catch {
        return { ok: false, firstBadSeq: seq, records: records.length }
      }
      if (!isAuditRecord(parsed)) {
        return { ok: false, firstBadSeq: seq, records: records.length }
      }
      records.push(parsed)
    }
    return { ok: true, records }
  }

  /**
   * Append records not yet written to the JSONL file (idempotent per record).
   */
  async flush(): Promise<void> {
    if (this.file === undefined) return
    const pending = this.chainRecords.slice(this.writtenCount)
    if (pending.length === 0) return
    const directory = dirname(this.file)
    if (directory !== '' && directory !== '.') {
      await mkdir(directory, { recursive: true })
    }
    const jsonl = pending.map((record) => JSON.stringify(record)).join('\n') + '\n'
    await appendFile(this.file, jsonl, 'utf8')
    this.writtenCount = this.chainRecords.length
  }

  /** Copies of the in-memory records (mutation-safe; each record copied). */
  get chain(): AuditRecord[] {
    return this.chainRecords.map((record) => ({ ...record }))
  }
}

function computeHash(record: AuditRecord): string {
  const { hash: _hash, ...rest } = record
  return createHash('sha256')
    .update(record.prevHash + canonicalJson(rest))
    .digest('hex')
}

function isAuditRecord(value: unknown): value is AuditRecord {
  if (typeof value !== 'object' || value === null) return false
  const record = value as Record<string, unknown>
  return (
    typeof record.seq === 'number' &&
    typeof record.ts === 'number' &&
    typeof record.tool === 'string' &&
    typeof record.outcome === 'string' &&
    typeof record.prevHash === 'string' &&
    typeof record.hash === 'string'
  )
}
