/**
 * Property-based tests (fast-check): security invariants that must hold for
 * every input, not just curated examples. The properties below encode the
 * guarantees the rest of the suite leans on: fail-closed defaults, pure and
 * ordered policy evaluation, tamper-evident audit chains, and correct
 * non-public IP classification.
 */
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import * as fc from 'fast-check'
import { afterAll, describe, expect, it } from 'vitest'

import { AuditJournal, type AuditEntryInput } from '../../src/audit.js'
import { isPrivateIPv4, parseIPv4 } from '../../src/egress.js'
import { matchToolGlob, PolicyEngine, type Rule } from '../../src/policy.js'

const toolNameArb = fc
  .tuple(fc.string({ minLength: 0, maxLength: 8 }), fc.integer({ min: 1, max: 3 }))
  .map(([prefix, parts]) =>
    [prefix || 't', ...Array.from({ length: parts }, (_, i) => `seg${i}`)].join('.')
  )

const callArb = fc.record({
  tool: toolNameArb,
  args: fc.dictionary(fc.string({ minLength: 1, maxLength: 6 }), fc.jsonValue()),
})

describe('policy properties', () => {
  it('evaluation is pure: the same call always yields the same decision', () => {
    fc.assert(
      fc.property(fc.array(fc.string({ minLength: 1 }), { maxLength: 8 }), callArb, (ids, call) => {
        const rules: Rule[] = ids.map((id) => ({ id, effect: 'deny' as const, match: {} }))
        const engine = new PolicyEngine(rules)
        expect(engine.evaluate(call)).toEqual(engine.evaluate(call))
      })
    )
  })

  it('fails closed: with no rules, every call is denied', () => {
    fc.assert(
      fc.property(callArb, (call) => {
        const decision = new PolicyEngine([]).evaluate(call)
        expect(decision.effect).toBe('deny')
      })
    )
  })

  it('first match wins: when two rules both match, the earlier rule decides', () => {
    fc.assert(
      fc.property(
        callArb,
        fc.option(fc.string({ minLength: 1 }), { nil: undefined }),
        (call, id) => {
          const first: Rule = { id: 'first', effect: 'deny', match: { tools: [call.tool] } }
          const second: Rule = { id: 'second', effect: 'allow', match: {} }
          const decision = new PolicyEngine([first, second]).evaluate(call)
          expect(decision.effect).toBe('deny')
          expect(decision.ruleId).toBe('first')

          // swapped order flips the outcome
          const flipped = new PolicyEngine([second, first]).evaluate(call)
          expect(flipped.effect).toBe('allow')
          expect(flipped.ruleId).toBe('second')
          void id
        }
      )
    )
  })

  it('glob semantics: exact patterns are string equality, ** matches anything', () => {
    fc.assert(
      fc.property(toolNameArb, toolNameArb, (pattern, tool) => {
        expect(matchToolGlob(pattern, tool)).toBe(pattern === tool)
        expect(matchToolGlob('**', tool)).toBe(true)
        expect(matchToolGlob(`prefix.**`, tool)).toBe(
          tool === 'prefix' || tool.startsWith('prefix.')
        )
      })
    )
  })
})

describe('audit chain properties', () => {
  let dir: string

  afterAll(async () => {
    if (dir !== undefined) await rm(dir, { recursive: true, force: true })
  })

  it('verifies its own records and detects tampering at the exact position', async () => {
    const outcomes = ['allowed', 'executed', 'denied'] as const
    const entriesArb = fc.array(
      fc.record({
        tool: toolNameArb,
        callId: fc.string({ minLength: 1, maxLength: 8 }),
        outcome: fc.constantFrom(...outcomes),
      }),
      { minLength: 2, maxLength: 12 }
    )
    const tamperIndexArb = fc.nat()

    const run = async (entries: AuditEntryInput[], n: number) => {
      dir = await mkdtemp(join(tmpdir(), 'toolgate-prop-'))
      const file = join(dir, 'audit.jsonl')
      const journal = new AuditJournal({ file })
      for (const entry of entries) await journal.record(entry)
      await journal.flush()

      // intact chain verifies
      const intact = await new AuditJournal({ file }).verify()
      expect(intact.valid).toBe(true)
      expect(intact.records).toBe(entries.length)

      // tamper one record's tool field in the durable copy
      const index = n % entries.length
      const lines = (await readFile(file, 'utf8')).split('\n').filter((line) => line !== '')
      const record = JSON.parse(lines[index] as string) as { tool: string; seq: number }
      const tampered = { ...record, tool: `tampered-${record.tool}` }
      lines[index] = JSON.stringify(tampered)
      await writeFile(file, lines.join('\n') + '\n', 'utf8')

      const broken = await new AuditJournal({ file }).verify()
      expect(broken.valid).toBe(false)
      expect(broken.firstBadSeq).toBe(index + 1)
      await rm(dir, { recursive: true, force: true })
    }

    await fc.assert(fc.asyncProperty(entriesArb, tamperIndexArb, run), { numRuns: 25 })
  })
})

describe('egress properties', () => {
  it('classifies non-public IPv4 ranges correctly for arbitrary octets', () => {
    const octetsArb = fc.array(fc.integer({ min: 0, max: 255 }), {
      minLength: 4,
      maxLength: 4,
    })
    fc.assert(
      fc.property(octetsArb, (octets) => {
        const a = octets[0] ?? -1
        const b = octets[1] ?? -1
        const inPrivateRange =
          a === 0 ||
          a === 10 ||
          a === 127 ||
          (a === 169 && b === 254) ||
          (a === 172 && b >= 16 && b <= 31) ||
          (a === 192 && b === 168) ||
          (a === 100 && b >= 64 && b <= 127)
        expect(isPrivateIPv4([a, b, 0, 0])).toBe(inPrivateRange)
      })
    )
  })

  it('parseIPv4 round-trips valid dotted quads', () => {
    const dottedArb = fc
      .array(fc.integer({ min: 0, max: 255 }), { minLength: 4, maxLength: 4 })
      .map((parts) => parts.join('.'))
    fc.assert(
      fc.property(dottedArb, (dotted) => {
        const parts = parseIPv4(dotted)
        if (parts === null) throw new Error('valid quad must parse')
        expect(parts.join('.')).toBe(dotted)
      })
    )
  })
})
