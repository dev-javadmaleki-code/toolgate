# Architecture

## System overview

`toolgate` is a security runtime for AI agent tool calls: a pure, ordered policy engine wrapped by a `ToolGate` that composes four controls — taint tracking, egress control, human approval, and a tamper-evident audit journal — around the actual tool executor.

```mermaid
flowchart TB
    AGENT["agent (LLM) proposes<br/>ToolCall: tool + args"] --> POLICY["PolicyEngine<br/>ordered, first-match-wins,<br/>fail-closed default"]

    POLICY -->|"deny"| TA_JOURNAL["AuditJournal<br/>SHA-256 hash chain, append-only"]
    POLICY -->|"requireApproval"| APPROVAL["ApprovalGate<br/>pending / resolve-allow / resolve-deny"]
    POLICY -->|"allow"| TAINT["TaintRegistry<br/>llm/tool/user taint marks on arg paths"]

    APPROVAL -->|"allowed"| TAINT
    APPROVAL -->|"denied / timeout"| TA_JOURNAL
    TAINT -->|"tainted arg at blocked position"| TA_JOURNAL
    TAINT -->|"clean"| EGRESS["EgressControl<br/>SSRF guard: schemes, hosts,<br/>private-range blocking (network tools)"]

    EGRESS -->|"blocked"| TA_JOURNAL
    EGRESS -->|"allowed"| EXEC["executor(call)<br/>timeout, AbortSignal"]
    EXEC --> TA_JOURNAL
    TA_JOURNAL --> JOURNAL_OUT["JSONL file, verifiable<br/>verify() → firstBadSeq"]
```

## The five controls

| Control  | Module        | Guarantee                                                                                                                                                                                                                                                          |
| -------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Policy   | `policy.ts`   | Pure function of `(rules, call)`; ordered, first-match-wins; no rule matched → **deny** (fail closed). Glob tool matching (`*` = one segment, `**` = any number), argument matchers on dotted paths (`equals` / `contains` / `startsWith` / `matches`).            |
| Taint    | `taint.ts`    | Argument-level provenance marks (`llm`, `tool`, user sources) by `callId` + dotted path; marks accumulate; `propagateResult` carries taint from inputs into outputs; a configurable taint policy blocks tainted values from sensitive positions.                   |
| Egress   | `egress.ts`   | SSRF guard for network tools: scheme allowlist, host allow/blocklists, port restrictions, and non-public IPv4/IPv6 range blocking (0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, 100.64/10 CGNAT; loopback, unique-local and link-local IPv6, IPv4-mapped). |
| Approval | `approval.ts` | `requireApproval` rules park a call as `PendingApproval` until resolved (allow/deny) or timed out — the human is in the loop for exactly the rules that ask for one.                                                                                               |
| Audit    | `audit.ts`    | Append-only hash chain: every record carries `prevHash` + `hash` (SHA-256 over the record); `flush()` appends to a JSONL file; `verify()` re-derives the whole chain and reports `firstBadSeq` — tamper-evident by construction.                                   |

## Execution pipeline (gate.ts)

`ToolGate.execute(call, { executor, signal })` runs the controls in order — policy → (approval) → taint → egress → executor with `executorTimeoutMs` — and writes exactly one audit record per terminal outcome (`allowed`, `executed`, `denied`, `approval_denied`, `taint_denied`, `egress_denied`, `timeout`, plus executor error states). Every early exit still journals; the audit trail is not optional.

## Module boundaries

```mermaid
flowchart LR
    index[index.ts] --> policy[policy.ts]
    index --> taint[taint.ts]
    index --> egress[egress.ts]
    index --> approval[approval.ts]
    index --> audit[audit.ts]
    index --> gate[gate.ts]
    gate --> policy
    gate --> taint
    gate --> egress
    gate --> approval
    gate --> audit
    policy --> types[types.ts]
    taint --> types
    egress --> types
    audit --> types
```

Rules: the five controls are independent modules that never import each other; `gate.ts` is the only composer. Zero runtime dependencies; Node ≥ 20.
