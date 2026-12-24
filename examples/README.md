# Examples

Runnable Node ESM scripts against the built package. Build first, then run:

```bash
npm run build

node examples/quick-start.mjs        # policy + approval + audit with a fake executor
node examples/ssrf-and-taint.mjs     # egress control table + explicit taint flow
```

All examples are offline — executors are simulated in memory, audit journals write to
a temporary directory, and no network access happens (`EgressControl` only decides).
