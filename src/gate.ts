/**
 * `ToolGate` — the composed runtime that sits between an agent and its tools.
 *
 * Pipeline (fixed order, every terminal path audits exactly once):
 *
 * 1. **Policy** — `PolicyEngine.evaluate`: `deny` short-circuits; a
 *    `requireApproval` decision waits for a human verdict via `ApprovalGate`.
 * 2. **Taint** — arguments marked with sources outside `taintPolicy.allowFrom`
 *    are denied.
 * 3. **Egress** — network tools have their `url` argument checked by
 *    `EgressControl`.
 * 4. **Execution** — the executor runs under a timeout, with `AbortSignal`
 *    observation. The executor signature takes no signal, so an abort makes
 *    the gate stop waiting (the discarded executor promise is kept handled).
 *
 * `execute` returns a structured result and does **not** throw for gated
 * outcomes (denials, timeouts, executor failures) — control flow stays data.
 * Use {@link ToolGate.executeOrThrow} when you prefer exceptions.
 *
 * @module
 */

import type { ApprovalGate, ApprovalVerdict } from './approval.js'
import type { AuditJournal, AuditRecord } from './audit.js'
import type { EgressControl } from './egress.js'
import { getArg } from './policy.js'
import type { PolicyEngine } from './policy.js'
import type { TaintRegistry } from './taint.js'
import { ToolGateError } from './types.js'
import type { GateOutcome, TaintSource, ToolCall } from './types.js'

/** Which taint sources may flow into tool args. */
export interface TaintPolicy {
  /**
   * Sources allowed in tool arguments. Default: `['user', 'trusted']` —
   * `llm`- and `tool`-tainted data is denied unless explicitly permitted.
   */
  allowFrom?: TaintSource[]
}

/** Options for {@link ToolGate}. */
export interface ToolGateOptions {
  /** Policy engine (required). */
  policy: PolicyEngine
  /** Egress control for network tools. */
  egress?: EgressControl
  /** Approval gate for `requireApproval` rules. */
  approvals?: ApprovalGate
  /** Taint registry consulted before execution. */
  taint?: TaintRegistry
  /** Audit journal — one record per terminal outcome. */
  journal?: AuditJournal
  /**
   * Tools whose `url` argument is egress-checked (exact names, e.g.
   * `['http.fetch', 'http.post']`).
   */
  networkTools?: string[]
  /** Taint policy. */
  taintPolicy?: TaintPolicy
  /** Executor timeout in milliseconds. Default: 10 000. */
  executorTimeoutMs?: number
  /** Injectable clock (milliseconds) for durations and timestamps. */
  clock?: () => number
}

/** Per-execution context. */
export interface ExecuteContext {
  /** The actual tool implementation to run when every gate passes. */
  executor: (call: ToolCall) => Promise<unknown>
  /** Call id used for taint lookups and audit records (fallback: `call.id`). */
  callId?: string
  /** Observed while awaiting approval and while the executor runs. */
  signal?: AbortSignal
}

/** Structured (non-throwing) result of {@link ToolGate.execute}. */
export interface ExecuteResult {
  /** Terminal outcome. */
  outcome: GateOutcome
  /** Executor return value (only for `outcome === 'executed'`). */
  result?: unknown
  /** Structured error for every non-`executed` outcome (except `allowed`). */
  error?: ToolGateError
  /** The audit record written for this call (when a journal is configured). */
  audit?: AuditRecord
  /** Wall-clock duration of the whole gated call. */
  durationMs: number
}

type Settled =
  | { kind: 'ok'; value: unknown }
  | { kind: 'err'; error: unknown }
  | { kind: 'timeout' }
  | { kind: 'abort' }

/**
 * The last line of defense between a model and your tools.
 *
 * Fails closed everywhere: a `requireApproval` decision without a configured
 * approval gate, a network tool without egress control, or taint enforcement
 * without a resolvable call id all deny (or reject) instead of skipping the
 * check.
 */
export class ToolGate {
  private readonly policy: PolicyEngine
  private readonly egress: EgressControl | undefined
  private readonly approvals: ApprovalGate | undefined
  private readonly taint: TaintRegistry | undefined
  private readonly journal: AuditJournal | undefined
  private readonly networkTools: Set<string>
  private readonly allowFrom: TaintSource[]
  private readonly executorTimeoutMs: number
  private readonly clock: () => number

  constructor(options: ToolGateOptions) {
    this.policy = options.policy
    this.egress = options.egress
    this.approvals = options.approvals
    this.taint = options.taint
    this.journal = options.journal
    this.networkTools = new Set(options.networkTools ?? [])
    this.allowFrom = [...(options.taintPolicy?.allowFrom ?? ['user', 'trusted'])]
    this.executorTimeoutMs = options.executorTimeoutMs ?? 10_000
    if (!Number.isFinite(this.executorTimeoutMs) || this.executorTimeoutMs <= 0) {
      throw new ToolGateError('invalid', 'executorTimeoutMs must be a positive number')
    }
    this.clock = options.clock ?? Date.now
  }

  /**
   * Run one call through the full pipeline.
   *
   * Does not throw for gated outcomes — denials, timeouts and executor
   * failures come back as `{ outcome, error }` (documented decision: control
   * flow stays data, so callers can switch on `outcome` and audit uniformly).
   * Throws {@link ToolGateError} with code `'invalid'` only for malformed
   * input (bad call shape, non-function executor, or taint enforcement
   * without a resolvable call id) — such calls never enter the pipeline and
   * are never audited.
   */
  async execute(call: ToolCall, ctx: ExecuteContext): Promise<ExecuteResult> {
    this.validate(call, ctx)
    const startedAt = this.clock()
    const callId = ctx.callId ?? call.id

    if (ctx.signal?.aborted) {
      return this.finish('error', call, callId, startedAt, {
        error: new ToolGateError('error', 'aborted before execution'),
      })
    }

    const decision = this.policy.evaluate(call)

    if (decision.effect === 'deny') {
      return this.finish('denied', call, callId, startedAt, {
        ruleId: decision.ruleId,
        error: new ToolGateError('denied', decision.reason),
      })
    }

    if (decision.effect === 'requireApproval') {
      const approvalFailure = await this.awaitApproval(call, ctx.signal)
      if (approvalFailure !== null) {
        return this.finish(approvalFailure.outcome, call, callId, startedAt, {
          ruleId: decision.ruleId,
          error: approvalFailure.error,
        })
      }
    }

    if (this.taint !== undefined) {
      const reason = this.taintDenyReason(call, callId as string)
      if (reason !== null) {
        return this.finish('taint_denied', call, callId, startedAt, {
          error: new ToolGateError('taint_denied', reason),
        })
      }
    }

    if (this.networkTools.has(call.tool)) {
      if (this.egress === undefined) {
        return this.finish('egress_denied', call, callId, startedAt, {
          error: new ToolGateError(
            'egress_denied',
            `tool "${call.tool}" is a network tool but no EgressControl is configured`
          ),
        })
      }
      const check = this.egress.checkUrl(String(call.args.url ?? ''))
      if (!check.allowed) {
        return this.finish('egress_denied', call, callId, startedAt, {
          error: new ToolGateError('egress_denied', check.reason),
        })
      }
    }

    const settled = await this.runExecutor(ctx, call)
    switch (settled.kind) {
      case 'ok':
        return this.finish('executed', call, callId, startedAt, {
          ruleId: decision.ruleId,
          result: settled.value,
        })
      case 'err':
        return this.finish('error', call, callId, startedAt, {
          ruleId: decision.ruleId,
          error: new ToolGateError('error', errorMessage(settled.error)),
        })
      case 'timeout':
        return this.finish('timeout', call, callId, startedAt, {
          ruleId: decision.ruleId,
          error: new ToolGateError(
            'timeout',
            `executor exceeded ${this.executorTimeoutMs}ms timeout`
          ),
        })
      case 'abort':
        return this.finish('error', call, callId, startedAt, {
          ruleId: decision.ruleId,
          error: new ToolGateError('error', 'aborted during execution'),
        })
    }
  }

  /**
   * {@link ToolGate.execute}, but throws the structured {@link ToolGateError}
   * for every non-`executed` outcome. Useful when callers already think in
   * exceptions; the audit record is still written before throwing.
   */
  async executeOrThrow(call: ToolCall, ctx: ExecuteContext): Promise<ExecuteResult> {
    const result = await this.execute(call, ctx)
    if (result.error !== undefined) throw result.error
    return result
  }

  /**
   * Verify the audit chain (passthrough). Without a journal configured this
   * reports `{ valid: true, records: 0 }`.
   */
  async verifyAudit(): Promise<{ valid: boolean; firstBadSeq?: number; records: number }> {
    if (this.journal === undefined) return { valid: true, records: 0 }
    return this.journal.verify()
  }

  /**
   * Currently pending approval requests (empty when no gate is configured).
   */
  pendingApprovals(): ReturnType<ApprovalGate['pending']> {
    return this.approvals?.pending() ?? []
  }

  private validate(call: ToolCall, ctx: ExecuteContext): void {
    const candidate = call as unknown
    if (typeof candidate !== 'object' || candidate === null) {
      throw new ToolGateError('invalid', 'call must be an object')
    }
    const record = candidate as Record<string, unknown>
    if (typeof record.tool !== 'string' || record.tool.trim() === '') {
      throw new ToolGateError('invalid', 'call.tool must be a non-empty string')
    }
    if (typeof record.args !== 'object' || record.args === null || Array.isArray(record.args)) {
      throw new ToolGateError('invalid', 'call.args must be an object')
    }
    if (typeof ctx.executor !== 'function') {
      throw new ToolGateError('invalid', 'ctx.executor must be a function')
    }
    if (this.taint !== undefined && (ctx.callId ?? record.id) === undefined) {
      throw new ToolGateError(
        'invalid',
        'taint enforcement requires ctx.callId or call.id so marks can be resolved'
      )
    }
  }

  private async awaitApproval(
    call: ToolCall,
    signal: AbortSignal | undefined
  ): Promise<{ outcome: GateOutcome; error: ToolGateError } | null> {
    if (this.approvals === undefined) {
      return {
        outcome: 'approval_denied',
        error: new ToolGateError(
          'approval_denied',
          'approval required but no ApprovalGate is configured'
        ),
      }
    }
    const { decided } = this.approvals.request(call)
    const verdict = await this.raceApproval(decided, signal)
    if (verdict.kind === 'abort') {
      return {
        outcome: 'error',
        error: new ToolGateError('error', 'aborted while awaiting approval'),
      }
    }
    if (!verdict.verdict.approved) {
      return {
        outcome: 'approval_denied',
        error: new ToolGateError('approval_denied', verdict.verdict.reason ?? 'denied by approver'),
      }
    }
    return null
  }

  private raceApproval(
    decided: Promise<ApprovalVerdict>,
    signal: AbortSignal | undefined
  ): Promise<{ kind: 'verdict'; verdict: ApprovalVerdict } | { kind: 'abort' }> {
    if (signal === undefined) {
      return decided.then((verdict) => ({ kind: 'verdict' as const, verdict }))
    }
    return new Promise((resolve) => {
      const onAbort = () => resolve({ kind: 'abort' as const })
      signal.addEventListener('abort', onAbort, { once: true })
      decided.then((verdict) => {
        signal.removeEventListener('abort', onAbort)
        resolve({ kind: 'verdict' as const, verdict })
      })
    })
  }

  private taintDenyReason(call: ToolCall, callId: string): string | null {
    if (this.taint === undefined) return null
    const taints = this.taint.taintOfCall(callId)
    for (const [argPath, sources] of Object.entries(taints)) {
      if (!getArg(call, argPath).found) continue
      const offending = sources.filter((source) => !this.allowFrom.includes(source))
      if (offending.length > 0) {
        return `arg "${argPath}" is tainted by [${offending.join(', ')}]; allowed sources are [${this.allowFrom.join(', ')}]`
      }
    }
    return null
  }

  private async runExecutor(ctx: ExecuteContext, call: ToolCall): Promise<Settled> {
    // Wrapped so the raced-away promise can never surface as an unhandled
    // rejection after a timeout/abort wins the race.
    const executorPromise = (async (): Promise<Settled> => {
      try {
        return { kind: 'ok', value: await ctx.executor(call) }
      } catch (error) {
        return { kind: 'err', error }
      }
    })()

    const racers: Promise<Settled>[] = [executorPromise]

    let timer: ReturnType<typeof setTimeout> | undefined
    const timeoutPromise = new Promise<Settled>((resolve) => {
      timer = setTimeout(() => resolve({ kind: 'timeout' }), this.executorTimeoutMs)
      // The timeout backstop must never keep the process alive.
      ;(timer as { unref?: () => void }).unref?.()
    })
    racers.push(timeoutPromise)

    let onAbort: (() => void) | undefined
    const signal = ctx.signal
    if (signal !== undefined && !signal.aborted) {
      const abortPromise = new Promise<Settled>((resolve) => {
        onAbort = () => resolve({ kind: 'abort' })
        signal.addEventListener('abort', onAbort, { once: true })
      })
      racers.push(abortPromise)
    }

    const settled = await Promise.race(racers)
    if (timer !== undefined) clearTimeout(timer)
    if (onAbort !== undefined && signal !== undefined) {
      signal.removeEventListener('abort', onAbort)
    }
    return settled
  }

  private async finish(
    outcome: GateOutcome,
    call: ToolCall,
    callId: string | undefined,
    startedAt: number,
    detail: { ruleId?: string; error?: ToolGateError; result?: unknown }
  ): Promise<ExecuteResult> {
    const durationMs = this.clock() - startedAt
    let audit: AuditRecord | undefined
    if (this.journal !== undefined) {
      audit = await this.journal.record({
        tool: call.tool,
        callId,
        outcome,
        ruleId: detail.ruleId,
        error: detail.error?.message,
        durationMs,
      })
    }
    return {
      outcome,
      result: detail.result,
      error: detail.error,
      audit,
      durationMs,
    }
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}
