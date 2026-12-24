import { describe, expect, it } from 'vitest'

import {
  ApprovalGate,
  AuditJournal,
  EgressControl,
  PolicyEngine,
  propagateResult,
  TaintRegistry,
  ToolGate,
  ToolGateError,
  type Rule,
  type ToolGateOptions,
} from '../../src/index.js'
import type { ToolCall } from '../../src/types.js'

const call = (tool: string, args: Record<string, unknown> = {}): ToolCall => ({ tool, args })

const baseRules: Rule[] = [
  { id: 'deny-shell-rm', effect: 'deny', match: { tools: ['shell.*'] } },
  { id: 'ask-human', effect: 'requireApproval', match: { tools: ['db.write'] } },
  { id: 'allow-fs', effect: 'allow', match: { tools: ['fs.*'] } },
  { id: 'allow-http', effect: 'allow', match: { tools: ['http.fetch'] } },
]

function fakeClock(start = 1_000) {
  let now = start
  return {
    now: () => now,
    advance: (ms: number) => {
      now += ms
    },
  }
}

function makeGate(overrides: Partial<ToolGateOptions> = {}): ToolGate {
  return new ToolGate({
    policy: new PolicyEngine(baseRules),
    journal: new AuditJournal(),
    ...overrides,
  })
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))

describe('ToolGate — happy path', () => {
  it('executes an allowed call and audits "executed" exactly once', async () => {
    const journal = new AuditJournal()
    const gate = makeGate({ journal })
    const result = await gate.execute(call('fs.read', { path: '/tmp/notes.txt' }), {
      executor: async () => 'file contents',
      callId: 'c1',
    })
    expect(result.outcome).toBe('executed')
    expect(result.result).toBe('file contents')
    expect(result.error).toBeUndefined()
    expect(result.audit).toMatchObject({
      tool: 'fs.read',
      callId: 'c1',
      outcome: 'executed',
      ruleId: 'allow-fs',
    })
    expect(journal.chain).toHaveLength(1)
    expect(result.durationMs).toBeGreaterThanOrEqual(0)
    expect(result.audit?.durationMs).toBeGreaterThanOrEqual(0)
  })

  it('does not require a journal to run', async () => {
    const gate = new ToolGate({ policy: new PolicyEngine(baseRules) })
    const result = await gate.execute(call('fs.read'), { executor: async () => 1 })
    expect(result.outcome).toBe('executed')
    expect(result.audit).toBeUndefined()
  })

  it('uses call.id as the audit callId when ctx.callId is absent', async () => {
    const journal = new AuditJournal()
    const gate = makeGate({ journal })
    const result = await gate.execute(
      { tool: 'fs.read', args: {}, id: 'from-call' },
      { executor: async () => null }
    )
    expect(result.audit?.callId).toBe('from-call')
  })
})

describe('ToolGate — policy denial', () => {
  it('returns "denied" without calling the executor', async () => {
    const journal = new AuditJournal()
    const gate = makeGate({ journal })
    let executorCalls = 0
    const result = await gate.execute(call('shell.exec', { cmd: 'ls' }), {
      executor: async () => {
        executorCalls++
        return 'never'
      },
    })
    expect(executorCalls).toBe(0)
    expect(result.outcome).toBe('denied')
    expect(result.result).toBeUndefined()
    expect(result.error).toBeInstanceOf(ToolGateError)
    expect(result.error?.code).toBe('denied')
    expect(result.error?.message).toContain('deny-shell-rm')
    expect(result.audit).toMatchObject({ outcome: 'denied', ruleId: 'deny-shell-rm' })
    expect(journal.chain).toHaveLength(1)
  })
})

describe('ToolGate — approval gates', () => {
  it('waits for a human verdict and executes after approval', async () => {
    const journal = new AuditJournal()
    const approvals = new ApprovalGate({ ttlMs: 60_000 })
    const gate = makeGate({ approvals, journal })
    let executorCalls = 0
    const pending = gate.execute(call('db.write', { table: 'users' }), {
      executor: async () => {
        executorCalls++
        return 1
      },
      callId: 'c1',
    })
    const [approval] = gate.pendingApprovals()
    expect(approval?.call.tool).toBe('db.write')
    expect(approvals.settle(approval?.id as string, { approved: true, reason: 'human ok' })).toBe(
      true
    )
    const result = await pending
    expect(executorCalls).toBe(1)
    expect(result.outcome).toBe('executed')
    expect(result.audit).toMatchObject({ outcome: 'executed', ruleId: 'ask-human' })
    expect(journal.chain).toHaveLength(1)
    expect(gate.pendingApprovals()).toEqual([])
  })

  it('returns "approval_denied" without executing when the approver denies', async () => {
    const approvals = new ApprovalGate({ ttlMs: 60_000 })
    const gate = makeGate({ approvals })
    let executorCalls = 0
    const pending = gate.execute(call('db.write'), {
      executor: async () => {
        executorCalls++
      },
    })
    const [approval] = gate.pendingApprovals()
    approvals.settle(approval?.id as string, { approved: false, reason: 'too risky' })
    const result = await pending
    expect(executorCalls).toBe(0)
    expect(result.outcome).toBe('approval_denied')
    expect(result.error?.code).toBe('approval_denied')
    expect(result.error?.message).toBe('too risky')
    expect(result.audit?.outcome).toBe('approval_denied')
    expect(result.audit?.ruleId).toBe('ask-human')
  })

  it('fails closed when a requireApproval rule has no ApprovalGate configured', async () => {
    const gate = makeGate()
    const result = await gate.execute(call('db.write'), { executor: async () => 'nope' })
    expect(result.outcome).toBe('approval_denied')
    expect(result.error?.message).toContain('no ApprovalGate')
  })

  it('auto-denies an expired approval (injectable clock)', async () => {
    const clock = fakeClock()
    const approvals = new ApprovalGate({ now: clock.now, ttlMs: 1_000 })
    const journal = new AuditJournal()
    const gate = makeGate({ approvals, journal, clock: clock.now })
    const pending = gate.execute(call('db.write'), { executor: async () => 'never' })
    clock.advance(1_000)
    expect(approvals.expireDue()).toBe(1)
    const result = await pending
    expect(result.outcome).toBe('approval_denied')
    expect(result.error?.message).toBe('expired')
    expect(journal.chain).toHaveLength(1)
  })

  it('returns "error" when aborted while awaiting approval', async () => {
    const approvals = new ApprovalGate({ ttlMs: 60_000 })
    const journal = new AuditJournal()
    const gate = makeGate({ approvals, journal })
    let executorCalls = 0
    const controller = new AbortController()
    const pending = gate.execute(call('db.write'), {
      executor: async () => {
        executorCalls++
      },
      signal: controller.signal,
    })
    controller.abort()
    const result = await pending
    expect(executorCalls).toBe(0)
    expect(result.outcome).toBe('error')
    expect(result.error?.message).toContain('aborted')
    expect(journal.chain).toHaveLength(1)
  })
})

describe('ToolGate — taint enforcement', () => {
  it('denies llm-tainted args under the default allowFrom', async () => {
    const taint = new TaintRegistry()
    const journal = new AuditJournal()
    const gate = makeGate({ taint, journal })
    taint.markArg('c1', 'cmd', 'llm')
    let executorCalls = 0
    const result = await gate.execute(call('fs.read', { cmd: 'ls' }), {
      executor: async () => {
        executorCalls++
      },
      callId: 'c1',
    })
    expect(executorCalls).toBe(0)
    expect(result.outcome).toBe('taint_denied')
    expect(result.error?.code).toBe('taint_denied')
    expect(result.error?.message).toContain('cmd')
    expect(result.error?.message).toContain('llm')
    expect(result.audit?.outcome).toBe('taint_denied')
    expect(journal.chain).toHaveLength(1)
  })

  it('executes llm-tainted args when allowFrom includes llm', async () => {
    const taint = new TaintRegistry()
    const gate = makeGate({ taint, taintPolicy: { allowFrom: ['user', 'trusted', 'llm'] } })
    taint.markArg('c1', 'cmd', 'llm')
    const result = await gate.execute(call('fs.read', { cmd: 'ls' }), {
      executor: async () => 'ok',
      callId: 'c1',
    })
    expect(result.outcome).toBe('executed')
  })

  it('executes user-tainted args under the default allowFrom', async () => {
    const taint = new TaintRegistry()
    const gate = makeGate({ taint })
    taint.markArg('c1', 'cmd', 'user')
    const result = await gate.execute(call('fs.read', { cmd: 'ls' }), {
      executor: async () => 'ok',
      callId: 'c1',
    })
    expect(result.outcome).toBe('executed')
  })

  it('denies taint on nested argument paths', async () => {
    const taint = new TaintRegistry()
    const gate = makeGate({ taint })
    taint.markArg('c1', 'cmd.0', 'tool')
    const result = await gate.execute(call('fs.read', { cmd: ['rm', '-rf'] }), {
      executor: async () => 'ok',
      callId: 'c1',
    })
    expect(result.outcome).toBe('taint_denied')
  })

  it('ignores marks for paths that are absent from the call args', async () => {
    const taint = new TaintRegistry()
    const gate = makeGate({ taint })
    taint.markArg('c1', 'cmd', 'llm')
    const result = await gate.execute(call('fs.read', { other: 1 }), {
      executor: async () => 'ok',
      callId: 'c1',
    })
    expect(result.outcome).toBe('executed')
  })

  it('fails closed (invalid) when taint enforcement has no call id', async () => {
    const taint = new TaintRegistry()
    const gate = makeGate({ taint })
    await expect(
      gate.execute(call('fs.read', { cmd: 'ls' }), { executor: async () => 'ok' })
    ).rejects.toThrow(ToolGateError)
  })

  it('resolves marks via call.id when ctx.callId is absent', async () => {
    const taint = new TaintRegistry()
    const gate = makeGate({ taint })
    taint.markArg('from-call', 'cmd', 'llm')
    const result = await gate.execute(
      { tool: 'fs.read', args: { cmd: 'ls' }, id: 'from-call' },
      {
        executor: async () => 'ok',
      }
    )
    expect(result.outcome).toBe('taint_denied')
  })

  it('supports the explicit propagation flow: tool output re-marked on the next call', async () => {
    const taint = new TaintRegistry()
    const gate = makeGate({ taint })
    const fetched = await gate.execute(call('http.fetch', { url: 'https://api.example.com' }), {
      executor: async () => ({ html: '<script>fetch("http://127.0.0.1")</script>' }),
      callId: 'c1',
    })
    expect(fetched.outcome).toBe('executed')
    propagateResult('c1', fetched.result, taint)
    expect(taint.taintOf('c1', 'html')).toEqual(['tool'])
    // The agent copies the (untrusted) output into the next call's args.
    taint.markArg('c2', 'prompt', 'tool')
    const result = await gate.execute(call('fs.write', { prompt: 'untrusted' }), {
      executor: async () => 'ok',
      callId: 'c2',
    })
    expect(result.outcome).toBe('taint_denied')
  })
})

describe('ToolGate — egress control', () => {
  it('denies a private url for a network tool without executing', async () => {
    const journal = new AuditJournal()
    const gate = makeGate({
      egress: new EgressControl(),
      networkTools: ['http.fetch'],
      journal,
    })
    let executorCalls = 0
    const result = await gate.execute(call('http.fetch', { url: 'https://127.0.0.1/admin' }), {
      executor: async () => {
        executorCalls++
      },
      callId: 'c1',
    })
    expect(executorCalls).toBe(0)
    expect(result.outcome).toBe('egress_denied')
    expect(result.error?.code).toBe('egress_denied')
    expect(result.error?.message).toContain('private')
    expect(result.audit?.outcome).toBe('egress_denied')
    expect(journal.chain).toHaveLength(1)
  })

  it('executes an allowed url for a network tool', async () => {
    const gate = makeGate({
      egress: new EgressControl({ allowedHosts: ['api.example.com'] }),
      networkTools: ['http.fetch'],
    })
    const result = await gate.execute(call('http.fetch', { url: 'https://api.example.com/v1' }), {
      executor: async () => ({ ok: true }),
      callId: 'c1',
    })
    expect(result.outcome).toBe('executed')
  })

  it('fails closed when a network tool has no EgressControl', async () => {
    const gate = makeGate({ networkTools: ['http.fetch'] })
    const result = await gate.execute(call('http.fetch', { url: 'https://8.8.8.8/' }), {
      executor: async () => 'nope',
    })
    expect(result.outcome).toBe('egress_denied')
    expect(result.error?.message).toContain('no EgressControl')
  })

  it('skips the egress check for non-network tools', async () => {
    const gate = makeGate({
      egress: new EgressControl(),
      networkTools: ['http.fetch'],
    })
    const result = await gate.execute(call('fs.read', { url: 'https://127.0.0.1/x' }), {
      executor: async () => 'ok',
    })
    expect(result.outcome).toBe('executed')
  })
})

describe('ToolGate — execution failures', () => {
  it('reports executor errors with the message in the audit record', async () => {
    const journal = new AuditJournal()
    const gate = makeGate({ journal })
    const result = await gate.execute(call('fs.read'), {
      executor: async () => {
        throw new Error('ENOENT: no such file')
      },
    })
    expect(result.outcome).toBe('error')
    expect(result.error?.code).toBe('error')
    expect(result.error?.message).toBe('ENOENT: no such file')
    expect(result.audit).toMatchObject({ outcome: 'error', error: 'ENOENT: no such file' })
    expect(journal.chain).toHaveLength(1)
  })

  it('stringifies non-Error executor rejections', async () => {
    const gate = makeGate()
    const result = await gate.execute(call('fs.read'), {
      executor: async () => {
        throw 'boom'
      },
    })
    expect(result.outcome).toBe('error')
    expect(result.error?.message).toBe('boom')
    expect(result.audit?.error).toBe('boom')
  })

  it('times out slow executors', async () => {
    const journal = new AuditJournal()
    const gate = makeGate({ journal, executorTimeoutMs: 40 })
    const result = await gate.execute(call('fs.read'), {
      executor: async () => {
        await sleep(400)
        return 'too late'
      },
    })
    expect(result.outcome).toBe('timeout')
    expect(result.error?.code).toBe('timeout')
    expect(result.error?.message).toContain('40')
    expect(result.audit?.outcome).toBe('timeout')
    expect(journal.chain).toHaveLength(1)
  })

  it('reports an aborted signal before execution without calling the executor', async () => {
    const journal = new AuditJournal()
    const gate = makeGate({ journal })
    const controller = new AbortController()
    controller.abort()
    let executorCalls = 0
    const result = await gate.execute(call('fs.read'), {
      executor: async () => {
        executorCalls++
      },
      signal: controller.signal,
    })
    expect(executorCalls).toBe(0)
    expect(result.outcome).toBe('error')
    expect(result.error?.message).toContain('aborted')
    expect(journal.chain).toHaveLength(1)
  })

  it('reports an abort that fires while the executor runs', async () => {
    const journal = new AuditJournal()
    const gate = makeGate({ journal })
    const controller = new AbortController()
    const pending = gate.execute(call('fs.read'), {
      executor: () => new Promise(() => {}),
      signal: controller.signal,
    })
    setTimeout(() => controller.abort(), 20)
    const result = await pending
    expect(result.outcome).toBe('error')
    expect(result.error?.message).toContain('aborted during execution')
    expect(journal.chain).toHaveLength(1)
  })
})

describe('ToolGate — input validation', () => {
  it('rejects a call without a tool name', async () => {
    const gate = makeGate()
    await expect(gate.execute({ tool: '', args: {} }, { executor: async () => 1 })).rejects.toThrow(
      ToolGateError
    )
  })

  it('rejects non-object args', async () => {
    const gate = makeGate()
    await expect(
      gate.execute(
        { tool: 'fs.read', args: null as unknown as Record<string, unknown> },
        {
          executor: async () => 1,
        }
      )
    ).rejects.toThrow(ToolGateError)
  })

  it('rejects a non-function executor', async () => {
    const gate = makeGate()
    await expect(
      gate.execute(call('fs.read'), { executor: 'nope' as unknown as () => Promise<unknown> })
    ).rejects.toThrow(/executor/)
  })

  it('rejects non-positive executor timeouts at construction', () => {
    expect(() => makeGate({ executorTimeoutMs: 0 })).toThrow(ToolGateError)
    expect(() => makeGate({ executorTimeoutMs: -5 })).toThrow(ToolGateError)
    expect(() => makeGate({ executorTimeoutMs: Number.NaN })).toThrow(ToolGateError)
  })
})

describe('ToolGate — audit discipline', () => {
  it('writes exactly one audit record per terminal outcome across all paths', async () => {
    const journal = new AuditJournal()
    const taint = new TaintRegistry()
    const approvals = new ApprovalGate({ ttlMs: 60_000 })
    const gate = makeGate({
      journal,
      taint,
      approvals,
      egress: new EgressControl(),
      networkTools: ['http.fetch'],
      executorTimeoutMs: 40,
    })
    taint.markArg('t1', 'cmd', 'llm')

    await gate.execute(call('fs.read'), { executor: async () => 1, callId: 'ok' }) // executed
    await gate.execute(call('shell.exec'), { executor: async () => 1, callId: 'd1' }) // denied
    const approvalPending = gate.execute(call('db.write'), {
      executor: async () => 1,
      callId: 'a1',
    })
    approvals.settle(gate.pendingApprovals()[0]?.id as string, { approved: false })
    await approvalPending // approval_denied
    await gate.execute(call('fs.read', { cmd: 'x' }), { executor: async () => 1, callId: 't1' }) // taint_denied
    await gate.execute(call('http.fetch', { url: 'https://10.0.0.1/' }), {
      executor: async () => 1,
      callId: 'e1',
    }) // egress_denied
    await gate.execute(call('fs.read'), {
      executor: async () => {
        throw new Error('x')
      },
      callId: 'er1',
    }) // error
    await gate.execute(call('fs.read'), { executor: () => sleep(400).then(() => 1), callId: 'to1' }) // timeout

    expect(journal.chain.map((record) => record.outcome)).toEqual([
      'executed',
      'denied',
      'approval_denied',
      'taint_denied',
      'egress_denied',
      'error',
      'timeout',
    ])
    expect(journal.chain.map((record) => record.seq)).toEqual([1, 2, 3, 4, 5, 6, 7])
    await expect(gate.verifyAudit()).resolves.toEqual({ valid: true, records: 7 })
  })

  it('verifyAudit reports zero records without a journal', async () => {
    const gate = new ToolGate({ policy: new PolicyEngine(baseRules) })
    await expect(gate.verifyAudit()).resolves.toEqual({ valid: true, records: 0 })
  })

  it('pendingApprovals is empty without an approval gate', () => {
    const gate = new ToolGate({ policy: new PolicyEngine(baseRules) })
    expect(gate.pendingApprovals()).toEqual([])
  })
})

describe('ToolGate — executeOrThrow', () => {
  it('throws the structured error for denied calls', async () => {
    const gate = makeGate()
    await expect(
      gate.executeOrThrow(call('shell.exec'), { executor: async () => 1 })
    ).rejects.toThrow(ToolGateError)
    try {
      await gate.executeOrThrow(call('shell.exec'), { executor: async () => 1 })
    } catch (error) {
      expect((error as ToolGateError).code).toBe('denied')
    }
  })

  it('returns the result for executed calls', async () => {
    const gate = makeGate()
    const result = await gate.executeOrThrow(call('fs.read'), { executor: async () => 'ok' })
    expect(result.outcome).toBe('executed')
    expect(result.result).toBe('ok')
  })
})
