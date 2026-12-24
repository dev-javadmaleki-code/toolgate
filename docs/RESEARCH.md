# Engineering research

Notes grounding the security design; see `docs/DECISIONS.md` for the decision log.

## Fail-safe defaults in access control

The principle (Saltzer & Schroeder, "The Mechanism of Economics of Online Systems", 1975): a mechanism must default to the condition that grants the _least_ privilege. Applied to agent tool calls: no matched rule → deny, because policies are written optimistically and read adversarially. The alternative default (allow, with a deny-list) inverts the reader's mental model — the OWASP API security guidance consistently recommends allow-lists over block-lists for exactly this reason. This library's policy engine is structurally an allow-list with explicit denials; it cannot represent an implicit allow.

## First-match-wins ordering (firewall semantics)

Ordered rules with first-match-wins are how production firewalls, `sudoers`, and CSS selectors behave — operators already read policies this way, and precedence is decidable by eye in one pass. The alternative (priority scores or specificity inference) forces operators to reason about an algorithm to predict an outcome. The audit record names the deciding `ruleId`, making every decision explainable after the fact.

## SSRF mitigations for LLM agents

The canonical attack on tool-using agents is the model (via prompt injection) fetching an internal URL — cloud metadata services first (every major cloud's instance-credential endpoint lives on link-local ranges). Mitigations, in order of reliability: allow-list external hosts (best), block private/reserved ranges (necessary, insufficient alone — DNS rebinding happens past the gate's check), and URL parsing before the fetch (this library). The IPv4-mapped-IPv6 case (`::ffff:10.0.0.1`) is a classic bypass of naive range checks and is covered explicitly.

## Taint tracking across a trust boundary

Taint tracking at argument granularity follows the provenance-tracking idea from both information-flow security and data lineage systems: label data with its origin, propagate labels through operations, and enforce policies at sinks. The hard problem in general systems is implicit flows (secrecy through control flow) — deliberately out of scope here: a tool-call boundary is an _observable_ boundary, and an LLM summarizing tainted data produces `llm`-sourced output by definition of who wrote it. The model is an approximation, stated as such in `docs/SECURITY.md`.

## Hash-chained audit logs

Chaining `hash = SHA-256(prevHash ‖ record)` is the same construction as blockchains' headers and certificate transparency logs: append-only, tamper-evident, locally verifiable. The trade versus a plain log (or a signed log) is detection without prevention — an editor can rewrite a suffix of the chain (recomputing hashes forward) unless the head hash is anchored elsewhere (a nightly notarization, a WORM bucket, an external transparency log). Within one host, the JSONL chain plus file permissions is the documented level of assurance; the design keeps `verify()` cheap so external anchoring can be built on top.

## Human-in-the-loop as a security control

Approval gates are the standard escalation for actions too consequential to automate (payments, deletes, external sends). The design principle adopted here: approval is a _state_ in the call lifecycle with an explicit timeout resolution (`approval_denied`), never an exception to retry — because retry-until-approved is exactly the failure mode of naive integrations, and an approval that times out open would make `requireApproval` meaningless under load.
