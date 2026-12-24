/**
 * Explicit, call-scoped taint registry.
 *
 * **This is a registry, not runtime value tracking.** toolgate deliberately
 * does not wrap values in magic proxies, does not follow data through your
 * program, and does not guess provenance. The embedding application marks
 * argument paths of a call with {@link TaintSource}s *before* handing the
 * call to `ToolGate.execute`, and the gate denies calls whose marked
 * arguments carry sources outside `taintPolicy.allowFrom`.
 *
 * Design decision: predictability over magic. Provenance that must be
 * re-derivable in an audit ("why was this call denied?") has to be explicit
 * data, not interpreter bookkeeping.
 *
 * @module
 */

import type { TaintSource } from './types.js'

/**
 * Registry of taint marks, keyed by call id, then by dotted argument path.
 *
 * Marks are per call id — the same path can carry different taint in
 * different calls. Nothing is inferred automatically except via
 * {@link propagateResult}.
 */
export class TaintRegistry {
  private readonly marks = new Map<string, Map<string, Set<TaintSource>>>()

  /**
   * Mark a single argument path of a call with a taint source. Repeated marks
   * accumulate (an argument can be both `llm`- and `tool`-tainted).
   */
  markArg(callId: string, argPath: string, source: TaintSource): void {
    let paths = this.marks.get(callId)
    if (!paths) {
      paths = new Map()
      this.marks.set(callId, paths)
    }
    let sources = paths.get(argPath)
    if (!sources) {
      sources = new Set()
      paths.set(argPath, sources)
    }
    sources.add(source)
  }

  /**
   * Bulk-mark a call from a `{ path: source }` record.
   */
  markCall(callId: string, sources: Record<string, TaintSource>): void {
    for (const [argPath, source] of Object.entries(sources)) {
      this.markArg(callId, argPath, source)
    }
  }

  /**
   * Sources marked on a specific argument path of a call (empty if none).
   */
  taintOf(callId: string, argPath: string): TaintSource[] {
    return [...(this.marks.get(callId)?.get(argPath) ?? [])]
  }

  /**
   * All marked paths of a call with their sources (empty object if none).
   */
  taintOfCall(callId: string): Record<string, TaintSource[]> {
    const result: Record<string, TaintSource[]> = {}
    const paths = this.marks.get(callId)
    if (!paths) return result
    for (const [argPath, sources] of paths) {
      result[argPath] = [...sources]
    }
    return result
  }

  /**
   * Clear marks for one call, or the entire registry when `callId` is omitted.
   */
  clear(callId?: string): void {
    if (callId === undefined) this.marks.clear()
    else this.marks.delete(callId)
  }
}

/**
 * Mark every string found in a tool result as `tool`-tainted under `callId`.
 *
 * The result tree is walked depth-first: object values are keyed by their
 * dotted path (`files.0.name`), array elements by their numeric index
 * (`items.2`), and a bare string result is marked under the empty path `''`.
 * Only string values are marked — numbers and booleans cannot smuggle
 * instructions. Circular references are handled (visited at most once).
 *
 * **The model (explicit, call-scoped, auditable):** this function does not
 * track data flow. It records, under the *originating* call id, which result
 * fields are untrusted tool output. The agent harness reads them with
 * `taintOfCall(callId)` and is responsible for explicitly re-marking any
 * derived value on the *next* call's arguments (`registry.markArg(nextCallId,
 * 'prompt', 'tool')`) before executing it. That hop is a deliberate,
 * inspectable decision instead of hidden magic.
 */
export function propagateResult(callId: string, result: unknown, registry: TaintRegistry): void {
  const seen = new Set<unknown>()
  const visit = (node: unknown, path: string): void => {
    if (typeof node === 'string') {
      registry.markArg(callId, path, 'tool')
      return
    }
    if (Array.isArray(node)) {
      if (seen.has(node)) return
      seen.add(node)
      node.forEach((item, index) => visit(item, path === '' ? String(index) : `${path}.${index}`))
      return
    }
    if (isPlainObject(node)) {
      if (seen.has(node)) return
      seen.add(node)
      for (const key of Object.keys(node)) {
        visit((node as Record<string, unknown>)[key], path === '' ? key : `${path}.${key}`)
      }
    }
  }
  visit(result, '')
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}
