# Testing

## Test policy

- **Security semantics are tested as invariants, not examples.** The fast-check property suite (`tests/property/policy.test.ts`, 7 properties) encodes fail-closed defaults, pure evaluation, first-match-wins ordering, glob semantics, tamper detection at the exact chain position, and non-public IP classification for arbitrary inputs.
- **The audit chain is tested adversarially.** Properties write real chains to temp JSONL files, tamper a random record in the durable copy, and assert `verify()` reports that exact `firstBadSeq` — the path an attacker would take, not an in-memory simulation.
- **Every control is tested standalone and composed.** Unit suites cover each module's contract; the integration suite drives the full `ToolGate` pipeline (policy → taint → egress → approval → executor → journal) through its terminal outcomes.
- **No network.** Egress checks run against parsed URLs and octet arrays; executors are injected; approvals are resolved programmatically.

## Suite inventory (175 cases, incl. 7 properties)

| Area           | Files                   | What is covered                                                                                                             |
| -------------- | ----------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| Policy engine  | `policy` (+ properties) | rule matching (tools globs, dotted arg paths, all four operators), ordering, default deny, warnings, glob segment semantics |
| Taint registry | `taint`                 | mark/lookup by call id and path, accumulation, `propagateResult`, taint policy enforcement at blocked positions             |
| Egress control | `egress` (+ properties) | schemes, host lists, ports, private ranges (IPv4 + IPv6 + mapped), URL parsing, metadata-endpoint blocking                  |
| Approval gate  | `approval`              | pending lifecycle, allow/deny resolution, timeout → `approval_denied`                                                       |
| Audit journal  | `audit` (+ properties)  | chain construction from genesis, flush/load round-trip, verify on intact/tampered/truncated chains, malformed-line handling |
| ToolGate       | `gate` (integration)    | full pipeline per terminal outcome, executor timeout, AbortSignal, journal completeness, `verifyAudit`                      |

## Invariants under test (property suite)

1. **Fail closed**: zero rules → every generated call denied.
2. **Purity**: the same call yields the identical decision, twice.
3. **First match wins**: swapping two matching rules flips the outcome deterministically.
4. **Glob semantics**: exact patterns are string equality; `**` matches anything; `prefix.**` is the prefix or a descendant.
5. **Tamper evidence**: modifying any record in the durable chain invalidates `verify()` at exactly that sequence number.
6. **IP classification**: arbitrary octets are classified private iff they fall in the RFC1918/reserved/CGNAT/metadata ranges.
7. **Parse round-trip**: valid dotted quads survive `parseIPv4`.

## Coverage gates

CI enforces 85/80/85/85. Current coverage across the suite meets those gates on every push (see the workflow badge); the numbers above are reproducible with `npm run test:coverage`.
