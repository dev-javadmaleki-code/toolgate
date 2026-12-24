/**
 * Optional LangGraph.js integration: a governed agent graph.
 *
 * `createGatedAgent` wires a StateGraph with:
 * - **state-driven execution** — a message-array state (`MessagesAnnotation`);
 * - **graph orchestration** — an `agent` node (any LangChain chat model) and
 *   a `tools` node that runs every requested tool call through a
 *   {@link ToolGate} (policy, taint, egress, audit);
 * - **conditional routing** — after the agent node, control flows to `tools`
 *   when the model requested tool calls, otherwise to `END`;
 * - **retry and recovery** — a denied or unknown tool call becomes a
 *   `ToolMessage` the model can react to (try another tool, rephrase,
 *   or answer), instead of crashing the graph;
 * - **checkpointing** — pass a saver (e.g. `MemorySaver`) to pause/resume
 *   graphs; every tool decision is already durable via the audit journal.
 *
 * This subpath is optional: `@langchain/core` and `@langchain/langgraph` are
 * peer dependencies, marked optional in `peerDependenciesMeta`. Import it
 * explicitly:
 *
 * ```ts
 * import { MemorySaver } from '@langchain/langgraph'
 * import { createGatedAgent } from 'toolgate/langgraph'
 *
 * const agent = createGatedAgent({ model, gate, executors, checkpointer: new MemorySaver() })
 * const { messages } = await agent.invoke({ messages: [new HumanMessage('hi')] })
 * ```
 *
 * @module
 */
import { END, MessagesAnnotation, START, StateGraph, type MemorySaver } from '@langchain/langgraph'
import { ToolMessage, type BaseMessage } from '@langchain/core/messages'
import type { BaseChatModel } from '@langchain/core/language_models/chat_models'

import type { ToolGate } from '../index.js'

/** Signature of the tool implementations the gated agent may run. */
export type GatedExecutor = (args: Record<string, unknown>, callId: string) => Promise<unknown>

/** Constructor fields for {@link createGatedAgent} and {@link createGatedToolNode}. */
export interface GatedAgentFields {
  /** The gate every tool call must pass before its executor runs. */
  gate: ToolGate
  /** Tool implementations by tool name; the gate's policy decides which run. */
  executors: Record<string, GatedExecutor>
}

/** Format a gated non-executed outcome as model-readable feedback. */
function toolFeedback(name: string, outcome: string, message: string): string {
  return `TOOL DENIED (${name}): ${outcome} — ${message}`
}

/**
 * Create the gated `tools` node: for every tool call in the last AI message,
 * run the executor through the gate and emit a `ToolMessage` with the
 * outcome. Denied calls, unknown tools and executor errors become feedback
 * the model can recover from — the graph keeps running.
 */
export function createGatedToolNode(fields: GatedAgentFields) {
  const { gate, executors } = fields
  return async (state: typeof MessagesAnnotation.State): Promise<{ messages: BaseMessage[] }> => {
    const last = state.messages[state.messages.length - 1]
    const calls =
      last !== undefined && 'tool_calls' in last && Array.isArray(last.tool_calls)
        ? last.tool_calls
        : []
    const out: BaseMessage[] = []
    for (const call of calls) {
      const { name, args, id } = call
      const executor = executors[name]
      if (executor === undefined) {
        out.push(
          new ToolMessage({
            tool_call_id: id,
            content: `TOOL UNKNOWN (${name}): no executor is registered for this tool`,
          })
        )
        continue
      }
      const result = await gate.execute(
        { tool: name, args: (args ?? {}) as Record<string, unknown>, id },
        {
          callId: id,
          executor: (approved) => Promise.resolve(executor(approved.args, approved.id ?? id)),
        }
      )
      if (result.outcome === 'executed') {
        const value = result.result
        out.push(
          new ToolMessage({
            tool_call_id: id,
            content: typeof value === 'string' ? value : JSON.stringify(value),
          })
        )
      } else {
        out.push(
          new ToolMessage({
            tool_call_id: id,
            content: toolFeedback(name, result.outcome, result.error?.message ?? 'denied'),
          })
        )
      }
    }
    return { messages: out }
  }
}

/** Route after the agent node: run tools when the model asked for them. */
function routeOnToolCalls(state: typeof MessagesAnnotation.State): 'tools' | 'end' {
  const last = state.messages[state.messages.length - 1]
  if (last !== undefined && 'tool_calls' in last && Array.isArray(last.tool_calls)) {
    if (last.tool_calls.length > 0) return 'tools'
  }
  return 'end'
}

/** Constructor fields for {@link createGatedAgent}. */
export interface CreateGatedAgentFields extends GatedAgentFields {
  /** Any LangChain chat model; the caller binds its tools (e.g. `model.bindTools`). */
  model: BaseChatModel
  /** Optional LangGraph checkpointer for pause/resume (e.g. `new MemorySaver()`). */
  checkpointer?: MemorySaver
}

/**
 * Build the gated agent graph: `START → agent ⇄ tools → END`.
 *
 * The agent node invokes the model over the message history; when the model
 * requests tool calls, the `tools` node runs each one through the gate.
 * Denials, unknown tools and executor errors come back as `ToolMessage`
 * feedback so the model can recover instead of the graph crashing. Every
 * terminal tool outcome lands in the gate's audit journal.
 */
export function createGatedAgent(fields: CreateGatedAgentFields) {
  const { model, checkpointer } = fields
  const toolNode = createGatedToolNode(fields)
  const agentNode = async (
    state: typeof MessagesAnnotation.State
  ): Promise<{
    messages: BaseMessage[]
  }> => {
    const response = await model.invoke(state.messages)
    return { messages: [response] }
  }
  return new StateGraph(MessagesAnnotation)
    .addNode('agent', agentNode)
    .addNode('tools', toolNode)
    .addEdge(START, 'agent')
    .addConditionalEdges('agent', routeOnToolCalls, { tools: 'tools', end: END })
    .addEdge('tools', 'agent')
    .compile(checkpointer !== undefined ? { checkpointer } : undefined)
}
