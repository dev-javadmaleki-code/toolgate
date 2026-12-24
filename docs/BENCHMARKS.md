# Benchmarks

## Environment

| Item    | Value                                                                                                                                                          |
| ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Runtime | Node.js v24.23.0 (development/CI container)                                                                                                                    |
| OS      | Linux (GitHub-hosted-class container)                                                                                                                          |
| Date    | 2026-12-24                                                                                                                                                     |
| Engine  | tinybench (warm-up 10 iterations, 500 ms measurement window per task)                                                                                          |
| Policy  | 7 rules: two argument-matched allows, a path-contains deny, a tool allow, a tool-prefix allow, a `requireApproval` for `http.**`, and a catch-all default deny |

Reproduce:

```bash
npm install
npm run build
npm run bench
```

## Results (measured 2026-12-24)

| Benchmark                                                    |    ops/sec | avg (ms) | p99 (ms) |
| ------------------------------------------------------------ | ---------: | -------: | -------: |
| policy evaluate, specific allow rule (read)                  |  3,015,341 |   0.0004 |   0.0007 |
| policy evaluate, falls through to default deny               |  1,361,879 |   0.0008 |   0.0012 |
| matchToolGlob (pure, 3 segments)                             |  3,205,421 |   0.0003 |   0.0004 |
| ToolGate.execute full pipeline (allow + audit hash chain)    |    205,474 |   0.0054 |   0.0160 |
| EgressControl.checkUrl, public host vs blocked private range |  1,118,673 |   0.0009 |   0.0015 |
| isPrivateIPv4 (pure, octets)                                 | 26,545,409 |       ~0 |       ~0 |

## Reading the numbers

- **The full security pipeline adds ~5.4 µs per allowed tool call** — that includes policy evaluation, taint lookup, the audit record with a SHA-256 hash-chain link, and outcome bookkeeping. Agent tool calls (file reads, HTTP requests, searches) take milliseconds to seconds; the gate's tax is three orders of magnitude below the work it guards.
- **Policy evaluation is sub-microsecond** — even the worst case here (falling through six rules to the default deny) stays under a microsecond. Ordered rules do not get slower for the calls that matter; specific rules match early.
- **Egress checking is ~1 µs per URL** including URL parsing, scheme/host/port policy and the private-range tests for both cases (a public host and the cloud-metadata address). The SSRF guard is effectively free at the request rates a single agent produces.
- **What is deliberately not here:** the approval flow (it waits for a human by design) and executor costs (application code, not the gate). File I/O of `flush()`/`verify()` is linear in chain length and tested in the suite, not benched.
