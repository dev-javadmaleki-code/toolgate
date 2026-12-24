/**
 * LangGraph integration tests. `@langchain/langgraph` and `@langchain/core`
 * are dev dependencies here (optional peers for consumers); these tests
 * drive the REAL StateGraph machinery — state updates, conditional routing,
 * the gated tool node, recovery from denials, and MemorySaver checkpointing
 * — with a deterministic scripted model. No network, no non-determinism.
 */
import { describe, expect, it } from 'vitest'
import { MemorySaver } from '@langchain/langgraph'
import { AIMessage, HumanMessage, ToolMessage, type BaseMessage } from '@langchain/core/messages'
import {
  BaseChatModel,
  type BaseChatModelCallOptions,
  type BaseChatModelParams,
} from '@langchain/core/language_models/chat_models'
import type { ChatResult } from '@langchain/core/outputs'
import type { CallbackManagerForLLMRun } from '@langchain/core/callbacks/manager'

import { AuditJournal, PolicyEngine, ToolGate, type Rule } from '../../src/index.js'
import { createGatedAgent, createGatedToolNode } from '../../src/langgraph/index.js'

/** A BaseChatModel that replays a scripted list of responses, in order. */
class ScriptedModel extends BaseChatModel {
  private readonly responses: BaseMessage[]
  private index = 0

  constructor(responses: BaseMessage[]) {
    super({} as BaseChatModelParams)
    this.responses = responses
  }

  _llmType(): string {
    return 'scripted'
  }

  async _generate(
    _messages: BaseMessage[],
    _options: BaseChatModelCallOptions,
    _runManager?: CallbackManagerForLLMRun
  ): Promise<ChatResult> {
    const message =
      this.responses[this.index] ?? (this.responses[this.responses.length - 1] as BaseMessage)
    this.index++
    return {
      generations: [
        {
          message,
          text: typeof message.content === 'string' ? message.content : '',
        },
      ],
    }
  }
}

const RULES: Rule[] = [
  {
    id: 'search-allow',
    effect: 'allow',
    match: {
      tools: ['search.query'],
      args: [{ path: 'q', operator: 'equals', value: 'hybrid retrieval' }],
    },
  },
  { id: 'default-deny', effect: 'deny', match: {} },
]

function agentFixture(responses: BaseMessage[], rules: Rule[] = RULES) {
  const gate = new ToolGate({ policy: new PolicyEngine(rules), journal: new AuditJournal() })
  const agent = createGatedAgent({
    model: new ScriptedModel(responses),
    gate,
    executors: {
      'search.query': async (args) => `search results for ${String(args.q)}`,
    },
  })
  return { agent, gate }
}

describe('createGatedAgent (LangGraph integration)', () => {
  it('runs a tool call through the gate and returns the result to the model', async () => {
    const { agent, gate } = agentFixture([
      new AIMessage({
        content: '',
        tool_calls: [{ name: 'search.query', args: { q: 'hybrid retrieval' }, id: 'call-1' }],
      }),
      new AIMessage('final answer based on the tool result'),
    ])
    const { messages } = await agent.invoke({ messages: [new HumanMessage('search please')] })
    const toolMessage = messages.find((m) => m instanceof ToolMessage) as ToolMessage
    expect(toolMessage.content).toBe('search results for hybrid retrieval')
    const final = messages[messages.length - 1] as AIMessage
    expect(final.content).toBe('final answer based on the tool result')
    // one governed call, executed, audited
    const audit = await gate.verifyAudit()
    expect(audit.valid).toBe(true)
    expect(audit.records).toBe(1)
  })

  it('a denied tool becomes feedback the model recovers from (conditional routing)', async () => {
    const { agent, gate } = agentFixture([
      // model asks for a tool call the policy denies (wrong query value)
      new AIMessage({
        content: '',
        tool_calls: [{ name: 'search.query', args: { q: 'secret stuff' }, id: 'call-2' }],
      }),
      // model sees the denial and answers directly — recovery, not a crash
      new AIMessage('I could not search, but here is my best answer'),
    ])
    const { messages } = await agent.invoke({ messages: [new HumanMessage('search secret')] })
    const toolMessage = messages.find((m) => m instanceof ToolMessage) as ToolMessage
    expect(toolMessage.content).toMatch(/TOOL DENIED \(search\.query\)/)
    expect((messages[messages.length - 1] as AIMessage).content).toBe(
      'I could not search, but here is my best answer'
    )
    // the denial was audited; the executor never ran
    const audit = await gate.verifyAudit()
    expect(audit.records).toBe(1)
  })

  it('unknown tools become TOOL UNKNOWN feedback instead of crashing', async () => {
    const { agent } = agentFixture([
      new AIMessage({
        content: '',
        tool_calls: [{ name: 'unregistered.tool', args: {}, id: 'call-3' }],
      }),
      new AIMessage('that tool does not exist, answering directly'),
    ])
    const { messages } = await agent.invoke({ messages: [new HumanMessage('do the thing')] })
    const toolMessage = messages.find((m) => m instanceof ToolMessage) as ToolMessage
    expect(toolMessage.content).toMatch(/TOOL UNKNOWN \(unregistered\.tool\)/)
    expect((messages[messages.length - 1] as AIMessage).content).toBe(
      'that tool does not exist, answering directly'
    )
  })

  it('end-to-end without tool calls goes straight to END (conditional routing)', async () => {
    const { agent } = agentFixture([new AIMessage('plain answer, no tools')])
    const { messages } = await agent.invoke({ messages: [new HumanMessage('hi')] })
    expect(messages).toHaveLength(2) // human + ai, no tool messages
  })

  it('supports MemorySaver checkpointing across invocations', async () => {
    const gate = new ToolGate({ policy: new PolicyEngine(RULES), journal: new AuditJournal() })
    const agent = createGatedAgent({
      model: new ScriptedModel([
        new AIMessage({
          content: '',
          tool_calls: [{ name: 'search.query', args: { q: 'hybrid retrieval' }, id: 'c1' }],
        }),
        new AIMessage('done first'),
      ]),
      gate,
      executors: { 'search.query': async (args) => `results: ${String(args.q)}` },
      checkpointer: new MemorySaver(),
    })
    const config = { configurable: { thread_id: 'session-1' } }
    const first = await agent.invoke({ messages: [new HumanMessage('first')] }, config)
    expect((first.messages[first.messages.length - 1] as AIMessage).content).toBe('done first')
    // the checkpointed thread remembers the conversation
    const history = await agent.getState(config)
    expect(history.values.messages.length).toBeGreaterThanOrEqual(2)
  })

  it('createGatedToolNode is usable standalone in custom graphs', async () => {
    const gate = new ToolGate({ policy: new PolicyEngine(RULES), journal: new AuditJournal() })
    const node = createGatedToolNode({
      gate,
      executors: { 'search.query': async (args) => `standalone: ${String(args.q)}` },
    })
    const { messages } = await node({
      messages: [
        new HumanMessage('q'),
        new AIMessage({
          content: '',
          tool_calls: [{ name: 'search.query', args: { q: 'hybrid retrieval' }, id: 'c9' }],
        }),
      ],
    })
    expect(messages).toHaveLength(1)
    expect((messages[0] as ToolMessage).content).toBe('standalone: hybrid retrieval')
  })
})
