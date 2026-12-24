/**
 * Human-in-the-loop approval gate with TTL-based auto-deny.
 *
 * `request()` returns a pending approval plus a promise that settles exactly
 * once — either through an explicit `settle()` call or automatically as
 * **denied** when the request expires. The clock and id generator are
 * injectable, so tests drive time deterministically.
 *
 * @module
 */

import { randomUUID } from 'node:crypto'

import type { ToolCall } from './types.js'

/** An approval request awaiting a human decision. */
export interface PendingApproval {
  /** Unique id used with `settle`. */
  id: string
  /** The call that is waiting. */
  call: ToolCall
  /** Creation time (`now()`). */
  createdAt: number
  /** Expiry deadline (`createdAt + ttlMs`). */
  expiresAt: number
  /** Whether a verdict (explicit or expiry) has been reached. Live flag. */
  settled: boolean
}

/** The verdict an approver delivers. */
export interface ApprovalVerdict {
  /** Whether the call may proceed. */
  approved: boolean
  /** Optional human explanation (audited by `ToolGate`). */
  reason?: string
}

/** Options for {@link ApprovalGate}. */
export interface ApprovalGateOptions {
  /** Time-to-live for requests in milliseconds. Default: 60 000. */
  ttlMs?: number
  /** Injectable clock (milliseconds). Default: `Date.now`. */
  now?: () => number
  /** Injectable id generator. Default: `crypto.randomUUID`. */
  idGen?: () => string
}

interface Entry {
  approval: PendingApproval
  decided: Promise<ApprovalVerdict>
  resolve: (verdict: ApprovalVerdict) => void
  timer: ReturnType<typeof setTimeout> | undefined
}

/**
 * Registry of approval decisions.
 *
 * Expiry semantics: a request is expired when `now() >= expiresAt`. Expired
 * requests auto-settle **denied** (reason `'expired'`) as soon as they are
 * touched by `settle`, `pending`, `request` or `expireDue`. When the default
 * real clock is in use, each request also schedules a timer so pending
 * decisions cannot hang forever; the timer re-checks `now()` before acting,
 * so injected clocks stay authoritative.
 *
 * Returned `PendingApproval` objects are live references — their `settled`
 * flag flips when a verdict is reached. Do not mutate them.
 */
export class ApprovalGate {
  private readonly ttlMs: number
  private readonly now: () => number
  private readonly idGen: () => string
  private readonly entries = new Map<string, Entry>()

  constructor(options: ApprovalGateOptions = {}) {
    this.ttlMs = options.ttlMs ?? 60_000
    this.now = options.now ?? Date.now
    this.idGen = options.idGen ?? randomUUID
  }

  /**
   * Register a new approval request.
   *
   * @param call - the call that requires a human decision
   * @returns the pending approval and a promise resolving with the verdict
   */
  request(call: ToolCall): {
    approval: PendingApproval
    decided: Promise<ApprovalVerdict>
  } {
    this.expireDue()
    const createdAt = this.now()
    const approval: PendingApproval = {
      id: this.idGen(),
      call,
      createdAt,
      expiresAt: createdAt + this.ttlMs,
      settled: false,
    }
    let resolve: (verdict: ApprovalVerdict) => void = () => {}
    const decided = new Promise<ApprovalVerdict>((res) => {
      resolve = res
    })
    const entry: Entry = { approval, decided, resolve, timer: undefined }
    this.entries.set(approval.id, entry)
    entry.timer = this.scheduleExpiry(entry)
    return { approval, decided }
  }

  /**
   * Deliver a verdict for a request.
   *
   * @returns `true` if the verdict was applied; `false` if the id is unknown,
   * already settled, or expired. Expired requests auto-settle denied before
   * returning `false`.
   */
  settle(id: string, verdict: ApprovalVerdict): boolean {
    const entry = this.entries.get(id)
    if (!entry || entry.approval.settled) return false
    if (this.now() >= entry.approval.expiresAt) {
      this.applyVerdict(entry, { approved: false, reason: 'expired' })
      return false
    }
    this.applyVerdict(entry, verdict)
    return true
  }

  /**
   * Look up a request by id (live reference, may be settled or expired).
   */
  get(id: string): PendingApproval | undefined {
    return this.entries.get(id)?.approval
  }

  /**
   * All genuinely pending (unsettled, unexpired) requests. Expired requests
   * are auto-settled denied first, so their `decided` promises resolve.
   */
  pending(): PendingApproval[] {
    this.expireDue()
    return [...this.entries.values()]
      .filter((entry) => !entry.approval.settled)
      .map((entry) => entry.approval)
  }

  /**
   * Settle every due request as denied and return how many were settled.
   */
  expireDue(): number {
    const now = this.now()
    let count = 0
    for (const entry of this.entries.values()) {
      if (entry.approval.settled) continue
      if (now >= entry.approval.expiresAt) {
        this.applyVerdict(entry, { approved: false, reason: 'expired' })
        count++
      }
    }
    return count
  }

  private applyVerdict(entry: Entry, verdict: ApprovalVerdict): void {
    if (entry.timer !== undefined) clearTimeout(entry.timer)
    entry.approval.settled = true
    entry.resolve(verdict)
  }

  /**
   * Real-time backstop for the lazy expiry checks. Fires after `ttlMs` of
   * wall-clock time and only acts if the injectable clock agrees the request
   * has expired — with an injected (fake) clock, tests stay in control.
   */
  private scheduleExpiry(entry: Entry): ReturnType<typeof setTimeout> | undefined {
    const timer = setTimeout(() => {
      if (entry.approval.settled) return
      if (this.now() >= entry.approval.expiresAt) {
        this.applyVerdict(entry, { approved: false, reason: 'expired' })
      }
    }, this.ttlMs)
    // Never keep the process alive just for an expiry backstop.
    ;(timer as { unref?: () => void }).unref?.()
    return timer
  }
}
