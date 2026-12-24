# Engineering decisions

Numbered log of significant design decisions.

## D1 — Fail closed by default

**Decision.** A call that matches no policy rule is **denied**, with a decision reason naming the default. The engine never invents an implicit allow.

**Why.** Security policies are written optimistically ("allow the things I listed") and read adversarially ("what did I forget?"). The default must answer the second question safely. Encoded as a fast-check property: with zero rules, every generated call is denied.

## D2 — Ordered rules, first match wins

**Decision.** Rules are an ordered list; the first rule that matches decides. No specificity inference, no priority numbers.

**Why.** Predictability and auditability: an operator reading the file can state exactly which rule produced a decision, in one pass, top to bottom — the same order the audit record's `ruleId` refers to. Property-tested: swapping two matching rules flips the outcome deterministically.

## D3 — Pure policy engine

**Decision.** Evaluation is a pure function of `(rules, call)` — no I/O, no clock, no global state; the only mutable surface is `lastWarnings`, reset on every `evaluate`.

**Why.** Purity makes the policy trivially testable (property: same call → identical decision), cacheable, and safe to run in speculative paths without side effects.

## D4 — Taint marks at argument granularity

**Decision.** Taint is tracked per `callId` + dotted argument path (`args.0.headers.1`), sources include `llm` and `tool` output, marks accumulate (an argument can be both), and `propagateResult` carries input taint into tool results.

**Why.** "The whole call is untrusted" is too coarse to allow anything, and "the whole agent is trusted" is too coarse to block anything. Argument-level provenance is what lets a policy allow `fs.read` while blocking `fs.write` with an LLM-controlled path.

## D5 — Egress control centered on SSRF

**Decision.** The egress guard checks scheme allowlists, host allow/blocklists, port restrictions and non-public IP ranges for both IPv4 and IPv6 (including IPv4-mapped), applied to the configured `networkTools`' `url` argument.

**Why.** The canonical agent attack is SSRF to cloud metadata (169.254.169.254) or internal services; blocking private ranges by default closes it. The IPv4-mapped check prevents the classic `::ffff:10.0.0.1` bypass.

## D6 — Hash-chained, append-only audit journal

**Decision.** Every terminal outcome produces exactly one audit record carrying `prevHash` + a SHA-256 `hash` over the record; `flush()` appends to a JSONL file; `verify()` re-derives the chain and reports `firstBadSeq` — never throwing on bad input.

**Why.** An audit log an attacker (or an operator) can silently edit is theater. A hash chain makes tampering detectable and localized; JSONL keeps the durable copy plain-text reviewable. Verified by a fast-check property that tampers a random record in the file and asserts detection at the exact sequence number.

## D7 — Human approval as a first-class state

**Decision.** `requireApproval` rules park calls as `PendingApproval` with an id; resolution (allow/deny) and timeout are explicit outcomes (`approval_denied` on timeout/denial), and every state transition lands in the journal.

**Why.** "Ask a human" is not an error path to retry — it is a state the agent runtime must model (UI prompts, notification fan-out). Making it first-class keeps callers from hacking around it.

## D8 — One journal record per terminal outcome

**Decision.** The gate writes exactly one audit record per call outcome — never per intermediate check.

**Why.** The journal answers "what happened to this call?" in one line; intermediate policy states are observable through decisions and telemetry, not by bloating the tamper-evident chain.
