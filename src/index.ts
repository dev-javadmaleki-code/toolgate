/**
 * toolgate — security runtime for AI agent tool calls.
 *
 * A small, dependency-free layer that sits between an LLM-driven agent and
 * the tools it wants to call: a deny-by-default policy engine, explicit
 * taint tracking, human approval gates, SSRF-hardened egress control and a
 * tamper-evident audit journal.
 *
 * ```ts
 * import {
 *   AuditJournal,
 *   EgressControl,
 *   PolicyEngine,
 *   ToolGate,
 *   type Rule,
 * } from 'toolgate'
 *
 * const rules: Rule[] = [
 *   { id: 'read-only', effect: 'allow', match: { tools: ['fs.read'] } },
 *   { id: 'ask-human', effect: 'requireApproval', match: { tools: ['shell.*'] } },
 * ]
 *
 * const gate = new ToolGate({
 *   policy: new PolicyEngine(rules),
 *   egress: new EgressControl({ allowedHosts: ['api.example.com'] }),
 *   journal: new AuditJournal({ file: 'audit.jsonl' }),
 *   networkTools: ['http.fetch'],
 * })
 *
 * const result = await gate.execute(
 *   { tool: 'fs.read', args: { path: '/etc/hosts' } },
 *   { executor: async (call) => readFile(call.args.path) }
 * )
 * ```
 *
 * @packageDocumentation
 */

// Types
export type { ToolCall, TaintSource, Decision, GateOutcome } from './types.js'
export { ToolGateError } from './types.js'

// Policy engine
export {
  PolicyEngine,
  getArg,
  matchToolGlob,
  type ArgLookup,
  type ArgMatcher,
  type PolicyEngineOptions,
  type Rule,
} from './policy.js'

// Taint tracking
export { TaintRegistry, propagateResult } from './taint.js'

// Approval gates
export type { ApprovalGateOptions, ApprovalVerdict, PendingApproval } from './approval.js'
export { ApprovalGate } from './approval.js'

// Egress control
export type { EgressCheckResult, EgressControlOptions } from './egress.js'
export { EgressControl, isPrivateIPv4, isPrivateIPv6, parseIPv4 } from './egress.js'

// Audit journal
export type { AuditEntryInput, AuditJournalOptions, AuditRecord, VerifyResult } from './audit.js'
export { AuditJournal, GENESIS_HASH } from './audit.js'

// Tool gate runtime
export type { ExecuteContext, ExecuteResult, TaintPolicy, ToolGateOptions } from './gate.js'
export { ToolGate } from './gate.js'
