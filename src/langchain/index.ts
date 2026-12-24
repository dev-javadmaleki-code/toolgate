/**
 * Optional LangChain.js adapter: `toGatedTool`.
 *
 * Wraps a tool implementation in a LangChain `DynamicTool` whose every
 * invocation is routed through a {@link ToolGate}: policy evaluation, taint
 * checks, egress control and the audit journal all apply before the executor
 * runs, and denials surface as feedback the agent can act on.
 *
 * This subpath is optional: `@langchain/core` is a peer dependency, marked
 * optional in `peerDependenciesMeta`. Import it explicitly:
 *
 * ```ts
 * import { toGatedTool } from 'toolgate/langchain'
 * const gated = toGatedTool({ name: 'search', description: '…', gate, executor })
 * await gated.invoke('hybrid retrieval')
 * ```
 *
 * @module
 */
import { DynamicTool } from '@langchain/core/tools'

import type { ExecuteResult, ToolGate, ToolCall } from '../index.js'

/** Constructor fields for {@link toGatedTool}. */
export interface GatedToolFields {
  /** Tool name; the policy and the model both refer to this name. */
  name: string
  /** Description the model sees when deciding to use the tool. */
  description: string
  /** The gate every invocation must pass. */
  gate: ToolGate
  /** The actual tool implementation; receives the gate-approved call. */
  executor: (call: ToolCall) => Promise<unknown>
  /**
   * How a denied call surfaces to the model:
   * - `'message'` (default) returns a structured denial message the agent
   *   can recover from (try a different tool or argument);
   * - `'throw'` rejects the tool promise for strict pipelines.
   */
  onDenial?: 'message' | 'throw'
}

/** Format a gated non-executed outcome as agent-readable feedback. */
function denialMessage(name: string, result: ExecuteResult): string {
  const reason = result.error?.message ?? 'denied by policy'
  return `TOOL DENIED (${name}): ${result.outcome} — ${reason}`
}

/**
 * Create a LangChain `DynamicTool` whose every call is governed by the
 * gate. The executor only ever sees calls the gate allowed; every terminal
 * outcome (executed or denied) lands in the gate's audit journal.
 */
export function toGatedTool(fields: GatedToolFields): DynamicTool {
  const { name, description, gate, executor, onDenial = 'message' } = fields
  return new DynamicTool({
    name,
    description,
    func: async (input: string): Promise<string> => {
      const result = await gate.execute(
        { tool: name, args: { input } },
        { executor: () => Promise.resolve(executor({ tool: name, args: { input } })) }
      )
      if (result.outcome === 'executed') {
        const value = result.result
        return typeof value === 'string' ? value : JSON.stringify(value)
      }
      if (onDenial === 'throw') {
        throw new Error(denialMessage(name, result))
      }
      return denialMessage(name, result)
    },
  })
}
