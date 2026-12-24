/**
 * LangChain adapter tests. `@langchain/core` is installed as a dev
 * dependency (and an optional peer dependency for consumers); these tests
 * exercise the real DynamicTool interface against the real ToolGate.
 */
import { describe, expect, it } from 'vitest'

import { AuditJournal, PolicyEngine, ToolGate, type Rule } from '../../src/index.js'
import { toGatedTool } from '../../src/langchain/index.js'

const RULES: Rule[] = [
  { id: 'search-allow', effect: 'allow', match: { tools: ['search.query'] } },
  { id: 'default-deny', effect: 'deny', match: {} },
]

function gateWithRules(rules: Rule[]) {
  return new ToolGate({ policy: new PolicyEngine(rules) })
}

describe('toGatedTool (LangChain adapter)', () => {
  it('executes allowed tools through the gate', async () => {
    const tool = toGatedTool({
      name: 'search.query',
      description: 'search the knowledge base',
      gate: gateWithRules(RULES),
      executor: async (call) => `results for ${(call.args.input as string) ?? ''}`,
    })
    const output = await tool.invoke('hybrid retrieval')
    expect(output).toBe('results for hybrid retrieval')
  })

  it('denied tools return structured feedback the agent can recover from', async () => {
    const tool = toGatedTool({
      name: 'fs.write',
      description: 'write files',
      gate: gateWithRules(RULES),
      executor: async () => 'unreachable',
    })
    const output = await tool.invoke('/etc/passwd')
    expect(output).toMatch(/TOOL DENIED \(fs\.write\): denied/)
  })

  it('onDenial: throw rejects the tool promise instead', async () => {
    const tool = toGatedTool({
      name: 'fs.write',
      description: 'write files',
      gate: gateWithRules(RULES),
      executor: async () => 'unreachable',
      onDenial: 'throw',
    })
    await expect(tool.invoke('/tmp/x')).rejects.toThrow(/TOOL DENIED/)
  })

  it('every invocation lands in the audit journal', async () => {
    const gate = new ToolGate({ policy: new PolicyEngine(RULES), journal: new AuditJournal() })
    const tool = toGatedTool({
      name: 'search.query',
      description: 'search',
      gate,
      executor: async () => 'ok',
    })
    await tool.invoke('one')
    await tool.invoke('two')
    const audit = await gate.verifyAudit()
    expect(audit.valid).toBe(true)
    expect(audit.records).toBe(2)
  })

  it('the executor never sees a denied call', async () => {
    let executed = 0
    const tool = toGatedTool({
      name: 'fs.write',
      description: 'write files',
      gate: gateWithRules(RULES),
      executor: async () => {
        executed++
        return 'unreachable'
      },
    })
    await tool.invoke('/tmp/nope')
    expect(executed).toBe(0)
  })
})
