# Security review

Threat model: this library _is_ the security control — it mediates every tool call an autonomous agent makes. The threats are prompt-injection-driven tool abuse, SSRF, taint laundering, and audit tampering.

## Findings and mitigations

**Prompt injection → dangerous tool calls — mitigated by policy + taint.** The model's output (`llm` taint source) reaching a dangerous argument position (a shell command, a write path, a URL) is the canonical attack. The layered answer: a fail-closed ordered policy (D1/D2) limits which tools run at all; argument-granular taint tracking (D4) lets a policy block `llm`-tainted values at sensitive positions even when the tool itself is allowed. This is defense in depth, not a guarantee: a policy that allows `shell.exec` with a `llm`-tainted `cmd` argument and no taint rule is still a bad policy. The library makes correct policies _expressible_; the operator writes them.

**SSRF — mitigated by egress control.** Network tools' URLs are checked against scheme/host/port policy and non-public IPv4/IPv6 ranges (including IPv4-mapped, closing the `::ffff:10.0.0.1` bypass) before the executor runs. The cloud-metadata address (169.254.169.254) is blocked by the default private-range policy. DNS-rebinding note: hostname resolution happens in the executor, not the gate — if your runtime resolves a public hostname to a private address, that hop is beyond this library's check. Deploy egress enforcement at the network layer if that threat matters to you.

**Taint laundering — mitigated by propagation, bounded by honesty.** `propagateResult` carries input taint into tool outputs, so taint survives a laundering attempt through one tool. What it cannot do is track taint through _inside_ opaque tools (an LLM summarizing a tainted file produces `llm`-tainted output by rule, which the default sources handle); the taint model is an approximation over observable boundaries, documented as such.

**Audit tampering — detectable, not preventable.** The hash chain (D6) makes any edit, deletion or reordering of the durable journal detectable at verification time, localized to the first bad record. An attacker with write access to the journal file can still destroy it entirely (delete the file) — pair with normal file-system security, off-host shipping, or append-only storage for retention.

**Approval bypass — blocked structurally.** `requireApproval` calls cannot execute without an explicit resolution; timeouts resolve to `approval_denied`, not to allow. The resolution surface is in-process by design — if your approver is remote, the transport's authentication is the operator's responsibility.

**Denial of service.** Policy evaluation is pure and sub-microsecond (see `docs/BENCHMARKS.md`); the executor timeout (`executorTimeoutMs`) bounds runaway tools; audit hashing is one SHA-256 per terminal outcome. No regex in the default matchers is unbounded (`matches` rules take a regex _source_ — write your own safely; the engine compiles what you supply).

**Supply chain.** Zero runtime dependencies; the dev-only tree is lockfile-pinned. No postinstall scripts.
