/**
 * Quick start: policy, approval gate and audit journal with a fake executor.
 *
 * Run:  npm run build && node examples/quick-start.mjs
 */
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { ApprovalGate, AuditJournal, EgressControl, PolicyEngine, ToolGate } from '../dist/index.js'

// Deny-by-default policy: explicit allows, one human checkpoint, one hard deny.
const policy = new PolicyEngine([
  {
    id: 'no-rm',
    effect: 'deny',
    match: { tools: ['shell.*'], args: [{ path: 'cmd', operator: 'startsWith', value: 'rm ' }] },
  },
  { id: 'read-ok', effect: 'allow', match: { tools: ['fs.read'] } },
  { id: 'http-ok', effect: 'allow', match: { tools: ['http.fetch'] } },
  { id: 'ask-before-write', effect: 'requireApproval', match: { tools: ['fs.*'] } },
])

const dir = await mkdtemp(join(tmpdir(), 'toolgate-quickstart-'))
const journal = new AuditJournal({ file: join(dir, 'audit.jsonl') })

const approvals = new ApprovalGate({ ttlMs: 60_000 })

const gate = new ToolGate({
  policy,
  approvals,
  egress: new EgressControl({ allowedHosts: ['api.example.com'] }),
  networkTools: ['http.fetch'],
  journal,
})

// Fake executor — replace with the real tool implementation.
const executor = async (call) => `${call.tool} ran with ${JSON.stringify(call.args)}`

// 1) Allowed call — executes and audits.
const read = await gate.execute(
  { tool: 'fs.read', args: { path: '/etc/hosts' } },
  { executor, callId: 'c1' }
)
console.log('1)', read.outcome, '→', read.result)

// 2) Injection-shaped call — denied by policy, executor never runs.
const destructive = await gate.execute(
  { tool: 'shell.exec', args: { cmd: 'rm -rf /' } },
  { executor, callId: 'c2' }
)
console.log('2)', destructive.outcome, '→', destructive.error.message)

// 3) requireApproval — parked until a human verdict arrives.
const write = gate.execute(
  { tool: 'fs.write', args: { path: '/tmp/out' } },
  { executor, callId: 'c3' }
)
const [approval] = gate.pendingApprovals()
console.log('3) pending approval for:', approval.call.tool)
approvals.settle(approval.id, { approved: false, reason: 'not today' })
console.log('3)', (await write).outcome, '→', (await write).error.message)

// 4) Network tool with a non-allow-listed host — egress denied.
const fetch = await gate.execute(
  { tool: 'http.fetch', args: { url: 'https://evil.example.org/exfil' } },
  { executor, callId: 'c4' }
)
console.log('4)', fetch.outcome, '→', fetch.error.message)

// 5) Persist the journal and verify the tamper-evident chain.
await journal.flush()
console.log('5)', await gate.verifyAudit(), 'written to', journal.chain.length, 'records')

await rm(dir, { recursive: true, force: true })
