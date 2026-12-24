/**
 * Ordered, first-match-wins policy engine for tool calls.
 *
 * The engine is pure: evaluation is a function of `(rules, call)` only —
 * no I/O, no clock, no global state. The only mutable surface is
 * {@link PolicyEngine.lastWarnings}, which is reset on every `evaluate` call
 * so it always describes the most recent evaluation.
 *
 * @module
 */

import type { Decision, ToolCall } from './types.js'

/**
 * Matches a single argument of a call by dotted path.
 */
export interface ArgMatcher {
  /**
   * Dotted path into `call.args`, e.g. `fs.path`, `cmd.0`, `http.headers.1`.
   * A missing path never matches.
   */
  path: string
  /** Comparison applied to the resolved value. */
  operator: 'equals' | 'contains' | 'startsWith' | 'matches'
  /** Comparison target; for `matches` this is a regex source string. */
  value: unknown
}

/**
 * A single policy rule.
 */
export interface Rule {
  /** Unique rule id; reported in decisions and audit records. */
  id: string
  /** What happens when the rule matches. */
  effect: 'allow' | 'deny' | 'requireApproval'
  /** Match constraints. */
  match: {
    /**
     * Tool name patterns (exact or glob: `*` = exactly one segment,
     * `**` = any number of segments, including zero).
     *
     * Omitted → the rule applies to every tool. An explicitly empty array
     * matches no tool (an empty disjunction).
     */
    tools?: string[]
    /**
     * Argument matchers — all of them must match (conjunction). An empty or
     * omitted array imposes no argument constraints (vacuous truth).
     */
    args?: ArgMatcher[]
  }
}

/** Options for {@link PolicyEngine}. */
export interface PolicyEngineOptions {
  /** Decision when no rule matches. Default: `'deny'` (fail closed). */
  default?: 'deny' | 'allow'
}

/** Result of a dotted-path lookup into a {@link ToolCall}. */
export interface ArgLookup {
  /** Whether the path resolved to an existing value. */
  found: boolean
  /** The resolved value (undefined when `found` is false). */
  value: unknown
}

/**
 * Match a tool name against a glob-ish pattern.
 *
 * Both sides are split on `.`; segments compare case-sensitively.
 * `*` matches exactly one segment; `**` matches any number of segments
 * including zero (so `fs.**` also matches `fs`).
 */
export function matchToolGlob(pattern: string, tool: string): boolean {
  return matchSegments(pattern.split('.'), tool.split('.'))
}

function matchSegments(pattern: string[], tool: string[]): boolean {
  if (pattern.length === 0) return tool.length === 0
  const head = pattern[0] as string
  const rest = pattern.slice(1)
  if (head === '**') {
    for (let skip = 0; skip <= tool.length; skip++) {
      if (matchSegments(rest, tool.slice(skip))) return true
    }
    return false
  }
  if (tool.length === 0) return false
  const toolHead = tool[0] as string
  if (head === '*' || head === toolHead) return matchSegments(rest, tool.slice(1))
  return false
}

/**
 * Resolve a dotted path against `call.args`.
 *
 * Numeric segments index into arrays (`cmd.0` → `args.cmd[0]`). Object keys
 * are matched verbatim. Returns `{ found: false }` as soon as any segment is
 * missing or the intermediate value is not traversable.
 */
export function getArg(call: ToolCall, path: string): ArgLookup {
  if (path === '') return { found: false, value: undefined }
  let current: unknown = call.args
  for (const segment of path.split('.')) {
    if (Array.isArray(current)) {
      const index = Number(segment)
      if (!Number.isInteger(index) || index < 0 || index >= current.length) {
        return { found: false, value: undefined }
      }
      current = current[index]
      continue
    }
    if (isPlainObject(current)) {
      if (!Object.prototype.hasOwnProperty.call(current, segment)) {
        return { found: false, value: undefined }
      }
      current = (current as Record<string, unknown>)[segment]
      continue
    }
    return { found: false, value: undefined }
  }
  return { found: true, value: current }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false
    return a.every((item, i) => deepEqual(item, b[i]))
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const aKeys = sortedKeys(a)
    const bKeys = sortedKeys(b)
    if (aKeys.length !== bKeys.length) return false
    return aKeys.every(
      (key) =>
        Object.prototype.hasOwnProperty.call(b, key) &&
        deepEqual((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key])
    )
  }
  return false
}

function sortedKeys(object: Record<string, unknown>): string[] {
  return Object.keys(object)
    .filter((key) => object[key] !== undefined)
    .sort()
}

/**
 * Ordered policy evaluator.
 *
 * Rules are evaluated in declaration order and the **first full match wins**:
 * a rule matches when its tool patterns match the call's tool name AND every
 * argument matcher matches. If no rule matches, the configured default
 * applies (`deny` unless overridden). Invalid regexes in `matches` operators
 * never match and are reported in {@link PolicyEngine.lastWarnings}.
 */
export class PolicyEngine {
  private readonly rules: Rule[]
  private readonly defaultEffect: 'deny' | 'allow'
  /** Warnings collected during the most recent `evaluate` call. */
  readonly lastWarnings: string[] = []

  constructor(rules: Rule[], options: PolicyEngineOptions = {}) {
    this.rules = rules
    this.defaultEffect = options.default ?? 'deny'
  }

  /**
   * Evaluate a tool call against the rule set.
   *
   * @param call - the call to evaluate
   * @returns the decision of the first matching rule, or the default decision
   */
  evaluate(call: ToolCall): Decision {
    this.lastWarnings.length = 0
    for (const rule of this.rules) {
      if (this.ruleMatches(rule, call)) {
        return {
          effect: rule.effect,
          ruleId: rule.id,
          reason: `matched rule "${rule.id}"`,
        }
      }
    }
    return {
      effect: this.defaultEffect,
      reason: `no rule matched; default ${this.defaultEffect}`,
    }
  }

  private ruleMatches(rule: Rule, call: ToolCall): boolean {
    const tools = rule.match.tools
    if (tools !== undefined) {
      // Empty list of alternatives matches nothing.
      if (tools.length === 0) return false
      if (!tools.some((pattern) => matchToolGlob(pattern, call.tool))) return false
    }
    const matchers = rule.match.args
    if (matchers !== undefined) {
      // Conjunction: every matcher must match.
      if (!matchers.every((matcher) => this.argMatches(matcher, call))) return false
    }
    return true
  }

  private argMatches(matcher: ArgMatcher, call: ToolCall): boolean {
    const lookup = getArg(call, matcher.path)
    if (!lookup.found) return false
    const actual = lookup.value
    switch (matcher.operator) {
      case 'equals':
        return deepEqual(actual, matcher.value)
      case 'contains':
        if (typeof actual === 'string') {
          return actual.includes(String(matcher.value))
        }
        if (Array.isArray(actual)) {
          return actual.some((item) => deepEqual(item, matcher.value))
        }
        return false
      case 'startsWith':
        return typeof actual === 'string' && actual.startsWith(String(matcher.value))
      case 'matches': {
        if (typeof actual !== 'string') return false
        const source = String(matcher.value)
        try {
          return new RegExp(source).test(actual)
        } catch {
          this.lastWarnings.push(
            `rule matcher for path "${matcher.path}" has invalid regex "${source}"; treated as no-match`
          )
          return false
        }
      }
      default:
        return false
    }
  }
}
