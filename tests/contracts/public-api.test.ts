/**
 * Contract tests: the public API surface of the package. These tests fail
 * whenever an exported symbol is removed, renamed or changes its documented
 * behavior — the guarantees downstream users build against.
 */
import { describe, expect, it } from 'vitest'
import * as toolgate from '../../src/index.js'
import {
  ApprovalGate,
  AuditJournal,
  EgressControl,
  PolicyEngine,
  TaintRegistry,
  ToolGate,
  getArg,
  isPrivateIPv4,
  matchToolGlob,
  parseIPv4,
} from '../../src/index.js'

const RULES = [
  { id: 'allow-search', effect: 'allow' as const, match: { tools: ['search.**'] } },
  { id: 'deny-all', effect: 'deny' as const, match: {} },
]

describe('public API surface', () => {
  it('exports the documented classes and functions', () => {
    expect(typeof ToolGate).toBe('function')
    expect(typeof PolicyEngine).toBe('function')
    expect(typeof AuditJournal).toBe('function')
    expect(typeof ApprovalGate).toBe('function')
    expect(typeof EgressControl).toBe('function')
    expect(typeof TaintRegistry).toBe('function')
    expect(typeof matchToolGlob).toBe('function')
    expect(typeof parseIPv4).toBe('function')
    expect(typeof isPrivateIPv4).toBe('function')
    expect(typeof toolgate.isPrivateIPv6).toBe('function')
    expect(typeof toolgate.propagateResult).toBe('function')
    expect(typeof getArg).toBe('function')
    expect(typeof toolgate.GENESIS_HASH).toBe('string')
  })

  it('matchToolGlob follows the documented segment semantics', () => {
    expect(matchToolGlob('search.query', 'search.query')).toBe(true)
    expect(matchToolGlob('search.*', 'search.query')).toBe(true)
    expect(matchToolGlob('search.*', 'search.deep.query')).toBe(false)
    expect(matchToolGlob('search.**', 'search.deep.query')).toBe(true)
    expect(matchToolGlob('**', 'anything.at.all')).toBe(true)
    expect(matchToolGlob('fs.**', 'fs')).toBe(true) // ** matches zero segments
  })

  it('parseIPv4 accepts the documented numeric forms, rejects names', () => {
    expect(parseIPv4('127.0.0.1')).toEqual([127, 0, 0, 1])
    expect(parseIPv4('2130706433')).toEqual([127, 0, 0, 1])
    expect(parseIPv4('example.com')).toBeNull()
    expect(isPrivateIPv4([127, 0, 0, 1])).toBe(true)
    expect(isPrivateIPv4([10, 1, 2, 3])).toBe(true)
    expect(isPrivateIPv4([8, 8, 8, 8])).toBe(false)
  })

  it('a default-deny policy denies, an explicit allow allows', async () => {
    const gate = new ToolGate({ policy: new PolicyEngine(RULES), journal: new AuditJournal() })
    const allowed = await gate.execute(
      { tool: 'search.query', args: { q: 'hybrid' } },
      { executor: () => Promise.resolve('results') }
    )
    expect(allowed.outcome).toBe('executed')
    expect(allowed.result).toBe('results')

    const denied = await gate.execute(
      { tool: 'fs.write', args: { path: '/tmp/x' } },
      { executor: () => Promise.resolve('unreachable') }
    )
    expect(denied.outcome).not.toBe('executed')
    expect(denied.durationMs).toBeGreaterThanOrEqual(0)

    const audit = await gate.verifyAudit()
    expect(audit.valid).toBe(true)
    expect(audit.records).toBe(2)
  })

  it('every terminal outcome is journaled with a verifiable hash chain', async () => {
    const gate = new ToolGate({ policy: new PolicyEngine(RULES), journal: new AuditJournal() })
    for (const tool of ['search.query', 'fs.write', 'search.other']) {
      await gate.execute({ tool, args: {} }, { executor: () => Promise.resolve('ok') })
    }
    const audit = await gate.verifyAudit()
    expect(audit.valid).toBe(true) // tamper-evident chain intact
    expect(audit.records).toBe(3)
  })

  it('ToolGateError carries structured context', () => {
    const error = new toolgate.ToolGateError('egress_denied', 'host is private')
    expect(error).toBeInstanceOf(Error)
    expect(error.message).toContain('host is private')
  })

  it('getArg reads nested argument paths', () => {
    const lookup = getArg({ tool: 't', args: { a: { b: 1 } } }, 'a.b')
    expect(lookup).toEqual({ found: true, value: 1 })
    expect(getArg({ tool: 't', args: { a: 1 } }, 'x.y').found).toBe(false)
  })
})
