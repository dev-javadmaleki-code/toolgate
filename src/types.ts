/**
 * Core value types shared across toolgate.
 *
 * @module
 */

/**
 * A single tool invocation requested by an agent (usually an LLM).
 */
export interface ToolCall {
  /** Tool name, e.g. `fs.read`, `http.fetch`, `shell.exec`. */
  tool: string
  /** Arguments as a plain JSON object. Values may be nested objects/arrays. */
  args: Record<string, unknown>
  /** Optional caller-supplied call id; used for taint marks and audit records. */
  id?: string
}

/**
 * Where a piece of data came from.
 *
 * - `llm` — model-generated text (prompt-injectable, untrusted).
 * - `user` — direct human input at this boundary (trusted by policy default).
 * - `tool` — output of a previous tool call (untrusted until sanitized).
 * - `trusted` — hardcoded by application code (trusted).
 */
export type TaintSource = 'llm' | 'user' | 'tool' | 'trusted'

/**
 * The outcome of a policy evaluation.
 */
export interface Decision {
  /** What the engine decided. */
  effect: 'allow' | 'deny' | 'requireApproval'
  /** Id of the rule that produced the decision (absent for default decisions). */
  ruleId?: string
  /** Human-readable explanation, safe to log and show to operators. */
  reason: string
}

/**
 * Terminal outcome of a gated tool execution.
 *
 * - `allowed` — decision-only allow; reserved for allow-without-execution
 *   results. `ToolGate.execute` never returns it in 0.1.0 (it returns
 *   `executed` on success) — it exists so low-level decision APIs share one
 *   outcome vocabulary.
 * - `executed` — the executor ran and resolved.
 * - `denied` — policy denied the call.
 * - `approval_denied` — an approver rejected the call, or the approval
 *   expired / no approval gate was configured.
 * - `taint_denied` — an argument carried taint from a source not in
 *   `taintPolicy.allowFrom`.
 * - `egress_denied` — the URL failed egress control.
 * - `error` — the executor (or an abort) failed.
 * - `timeout` — the executor exceeded `executorTimeoutMs`.
 */
export type GateOutcome =
  | 'allowed'
  | 'executed'
  | 'denied'
  | 'approval_denied'
  | 'taint_denied'
  | 'egress_denied'
  | 'error'
  | 'timeout'

/**
 * Error thrown (or returned) by toolgate with a stable machine-readable code.
 */
export class ToolGateError extends Error {
  /** Stable error code — a {@link GateOutcome} or `invalid` for malformed input. */
  readonly code: GateOutcome | 'invalid'

  constructor(code: GateOutcome | 'invalid', message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'ToolGateError'
    this.code = code
  }
}
