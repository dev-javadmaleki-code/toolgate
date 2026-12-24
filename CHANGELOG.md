# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-12-23

Initial release.

### Added

- `PolicyEngine`: ordered, first-match-wins rule evaluation with deny-by-default,
  tool globs (`*` one segment, `**` any number of segments) and dotted-path
  argument matchers (`equals`, `contains`, `startsWith`, `matches`).
- `TaintRegistry`: explicit, call-scoped taint marks per argument path with
  `markArg` / `markCall` / `taintOf` / `taintOfCall` / `clear`, plus
  `propagateResult` for marking strings found in tool results as `tool`-tainted.
- `ApprovalGate`: human-in-the-loop approval requests with TTL, auto-deny on
  expiry, injectable clock and id generator, `settle` / `pending` / `expireDue`.
- `EgressControl`: SSRF guard for tool-supplied URLs — scheme allow-list,
  host block/allow globs, private-range guard (IPv4 + IPv6, including
  non-decimal IPv4 encodings) and port restrictions.
- `AuditJournal`: tamper-evident hash-chained audit log (SHA-256, full 64-hex
  digests, genesis `0`×64) with JSONL persistence, `load` and `verify`.
- `ToolGate`: single entry point composing policy → approval → taint → egress →
  execution (timeout, `AbortSignal` forwarding) with exactly one audit record
  per call, plus `executeOrThrow`, `verifyAudit` and `pendingApprovals`.
- Typed error taxonomy (`ToolGateError` with stable outcome codes).
- 168 offline tests (unit + integration) with enforced coverage thresholds.
