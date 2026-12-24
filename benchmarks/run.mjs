/**
 * toolgate benchmark suite.
 *
 * Run with:  npm run build && npm run bench
 *
 * Uses tinybench directly (warm-up iterations before measurement). All
 * benchmarks exercise the public API from dist/index.js. The interesting
 * number is the per-call gate overhead: what a security runtime adds to
 * every tool invocation an agent makes (policy evaluation, taint lookups,
 * audit hash-chaining) — versus the tool execution itself.
 */
import { Bench } from 'tinybench'
import {
  AuditJournal,
  EgressControl,
  PolicyEngine,
  ToolGate,
  isPrivateIPv4,
  matchToolGlob,
} from '../dist/index.js'

/** Realistic policy: specific tool rules first, broad defaults last. */
const RULES = [
  {
    id: 'read-public',
    effect: 'allow',
    match: {
      tools: ['fs.read'],
      args: [{ path: 'path', operator: 'startsWith', value: '/var/data/' }],
    },
  },
  {
    id: 'write-tmp',
    effect: 'allow',
    match: {
      tools: ['fs.write'],
      args: [{ path: 'path', operator: 'startsWith', value: '/tmp/' }],
    },
  },
  {
    id: 'no-node-modules',
    effect: 'deny',
    match: {
      tools: ['fs.**'],
      args: [{ path: 'path', operator: 'contains', value: 'node_modules' }],
    },
  },
  { id: 'search-allow', effect: 'allow', match: { tools: ['search.query'] } },
  { id: 'calc-allow', effect: 'allow', match: { tools: ['calc.**'] } },
  { id: 'net-approval', effect: 'requireApproval', match: { tools: ['http.**'] } },
  { id: 'default-deny', effect: 'deny', match: {} },
]

const CALLS = {
  readData: { tool: 'fs.read', args: { path: '/var/data/report.json' } },
  writeTmp: { tool: 'fs.write', args: { path: '/tmp/cache/blob-1.bin' } },
  search: { tool: 'search.query', args: { q: 'hybrid retrieval', limit: 10 } },
  http: { tool: 'http.fetch', args: { url: 'https://api.example.com/v1/chat' } },
}

const policy = new PolicyEngine(RULES)

const gate = new ToolGate({
  policy,
  journal: new AuditJournal(),
  networkTools: ['http.fetch'],
  egress: new EgressControl({ blockPrivateRanges: true }),
})

const OK_EXECUTOR = async () => ({ ok: true })

const bench = new Bench({ warmupIterations: 10, time: 500 })

bench
  .add('policy evaluate, specific allow rule (read)', () => {
    const decision = policy.evaluate(CALLS.readData)
    if (decision.effect !== 'allow') throw new Error('policy must allow a matched rule')
  })
  .add('policy evaluate, falls through to default deny', () => {
    const decision = policy.evaluate({ tool: 'shell.exec', args: { cmd: 'ls' } })
    if (decision.effect !== 'deny') throw new Error('default must deny')
  })
  .add('matchToolGlob (pure, 3 segments)', () => {
    if (!matchToolGlob('http.**', 'http.fetch')) throw new Error('glob must match')
    if (matchToolGlob('fs.read', 'fs.write')) throw new Error('glob must not match')
  })
  .add('ToolGate.execute full pipeline (allow + audit hash chain)', async () => {
    const result = await gate.execute(CALLS.search, { executor: OK_EXECUTOR })
    if (result.outcome !== 'executed') throw new Error('gate must execute the allowed call')
  })
  .add('EgressControl.checkUrl, public host vs blocked private range', () => {
    const ok = new EgressControl({ blockPrivateRanges: true }).checkUrl(
      'https://api.example.com/v1'
    )
    if (!ok.allowed) throw new Error('public host must be allowed')
    const blocked = new EgressControl({ blockPrivateRanges: true }).checkUrl(
      'http://169.254.169.254/latest/meta-data'
    )
    if (blocked.allowed) throw new Error('metadata address must be blocked')
  })
  .add('isPrivateIPv4 (pure, octets)', () => {
    if (!isPrivateIPv4([10, 0, 0, 1])) throw new Error('10/8 must be private')
    if (isPrivateIPv4([93, 184, 216, 34])) throw new Error('public address must not be private')
    isPrivateIPv4([169, 254, 169, 254]) // metadata endpoint
  })

await bench.run()

console.log('policy: 7 rules (specific allows, a deny, requireApproval, default-deny)\n')
const header =
  'benchmark'.padEnd(56) +
  'ops/sec'.padStart(12) +
  '  avg (ms)'.padStart(12) +
  '  p99 (ms)'.padStart(10)
console.log(header)
console.log('-'.repeat(header.length))
for (const task of bench.tasks) {
  const result = task.result
  if (result === undefined || result.state !== 'completed') {
    console.log(`${task.name.padEnd(56)}${result?.state ?? 'skipped'}`)
    continue
  }
  const ops = Math.round(result.throughput.mean)
  console.log(
    task.name.padEnd(56) +
      ops.toLocaleString().padStart(12) +
      result.latency.mean.toFixed(4).padStart(12) +
      result.latency.p99.toFixed(4).padStart(10)
  )
}
