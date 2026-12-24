import { describe, expect, it } from 'vitest'

import { ApprovalGate } from '../../src/index.js'
import type { ToolCall } from '../../src/types.js'

const call = (tool: string): ToolCall => ({ tool, args: {} })

function fakeClock(start = 1_000) {
  let now = start
  return {
    now: () => now,
    advance: (ms: number) => {
      now += ms
    },
  }
}

describe('ApprovalGate', () => {
  it('creates a pending approval with timing metadata', () => {
    const clock = fakeClock()
    const gate = new ApprovalGate({ now: clock.now, ttlMs: 5_000, idGen: () => 'id-1' })
    const { approval, decided } = gate.request(call('shell.exec'))
    expect(approval.id).toBe('id-1')
    expect(approval.createdAt).toBe(1_000)
    expect(approval.expiresAt).toBe(6_000)
    expect(approval.settled).toBe(false)
    expect(approval.call.tool).toBe('shell.exec')
    expect(decided).toBeInstanceOf(Promise)
  })

  it('resolves decided with approved=true when settled approve', async () => {
    const gate = new ApprovalGate({ idGen: () => 'id-1' })
    const { approval, decided } = gate.request(call('shell.exec'))
    expect(gate.settle(approval.id, { approved: true, reason: 'looks safe' })).toBe(true)
    await expect(decided).resolves.toEqual({ approved: true, reason: 'looks safe' })
    expect(approval.settled).toBe(true)
  })

  it('resolves decided with approved=false when settled deny', async () => {
    const gate = new ApprovalGate({ idGen: () => 'id-1' })
    const { approval, decided } = gate.request(call('shell.exec'))
    gate.settle(approval.id, { approved: false, reason: 'destructive' })
    await expect(decided).resolves.toEqual({ approved: false, reason: 'destructive' })
  })

  it('returns false and ignores the verdict when settling twice', async () => {
    const gate = new ApprovalGate({ idGen: () => 'id-1' })
    const { approval, decided } = gate.request(call('shell.exec'))
    expect(gate.settle(approval.id, { approved: true })).toBe(true)
    expect(gate.settle(approval.id, { approved: false })).toBe(false)
    await expect(decided).resolves.toEqual({ approved: true })
  })

  it('returns false for unknown ids', () => {
    const gate = new ApprovalGate()
    expect(gate.settle('ghost', { approved: true })).toBe(false)
  })

  it('exposes pending requests and hides settled ones', () => {
    const gate = new ApprovalGate({
      idGen: (() => {
        let n = 0
        return () => `id-${++n}`
      })(),
    })
    gate.request(call('a'))
    gate.request(call('b'))
    expect(gate.pending().map((approval) => approval.call.tool)).toEqual(['a', 'b'])
    gate.settle('id-1', { approved: true })
    expect(gate.pending().map((approval) => approval.call.tool)).toEqual(['b'])
  })

  it('looks up requests by id, including settled ones', () => {
    const gate = new ApprovalGate({ idGen: () => 'id-1' })
    gate.request(call('shell.exec'))
    expect(gate.get('id-1')?.call.tool).toBe('shell.exec')
    gate.settle('id-1', { approved: false })
    expect(gate.get('id-1')?.settled).toBe(true)
    expect(gate.get('ghost')).toBeUndefined()
  })

  it('uses a default ttl of 60 seconds', () => {
    const clock = fakeClock()
    const gate = new ApprovalGate({ now: clock.now })
    const { approval } = gate.request(call('t'))
    expect(approval.expiresAt - approval.createdAt).toBe(60_000)
  })

  it('auto-denies an expired request on settle and returns false', async () => {
    const clock = fakeClock()
    const gate = new ApprovalGate({ now: clock.now, ttlMs: 1_000, idGen: () => 'id-1' })
    const { approval, decided } = gate.request(call('shell.exec'))
    clock.advance(1_000)
    expect(gate.settle(approval.id, { approved: true })).toBe(false)
    await expect(decided).resolves.toEqual({ approved: false, reason: 'expired' })
    expect(approval.settled).toBe(true)
    expect(gate.settle(approval.id, { approved: true })).toBe(false)
  })

  it('expireDue settles due requests as denied and returns the count', async () => {
    const clock = fakeClock()
    const gate = new ApprovalGate({
      now: clock.now,
      ttlMs: 1_000,
      idGen: (() => {
        let n = 0
        return () => `id-${++n}`
      })(),
    })
    const first = gate.request(call('a'))
    clock.advance(500)
    gate.request(call('b'))
    expect(gate.expireDue()).toBe(0)
    clock.advance(600) // first is now past its deadline, second is not
    expect(gate.expireDue()).toBe(1)
    await expect(first.decided).resolves.toEqual({ approved: false, reason: 'expired' })
    expect(gate.get('id-2')?.settled).toBe(false)
    expect(gate.pending().map((approval) => approval.call.tool)).toEqual(['b'])
  })

  it('treats expiry as inclusive (now >= expiresAt)', async () => {
    const clock = fakeClock()
    const gate = new ApprovalGate({ now: clock.now, ttlMs: 1_000, idGen: () => 'id-1' })
    const { decided } = gate.request(call('t'))
    clock.advance(999)
    expect(gate.expireDue()).toBe(0)
    clock.advance(1)
    expect(gate.expireDue()).toBe(1)
    await expect(decided).resolves.toEqual({ approved: false, reason: 'expired' })
  })

  it('pending() auto-settles expired requests as denied', async () => {
    const clock = fakeClock()
    const gate = new ApprovalGate({ now: clock.now, ttlMs: 100, idGen: () => 'id-1' })
    const { decided } = gate.request(call('t'))
    clock.advance(101)
    expect(gate.pending()).toEqual([])
    await expect(decided).resolves.toEqual({ approved: false, reason: 'expired' })
  })

  it('request() sweeps expired older requests', async () => {
    const clock = fakeClock()
    const gate = new ApprovalGate({
      now: clock.now,
      ttlMs: 100,
      idGen: (() => {
        let n = 0
        return () => `id-${++n}`
      })(),
    })
    const first = gate.request(call('a'))
    clock.advance(101)
    const second = gate.request(call('b'))
    await expect(first.decided).resolves.toEqual({ approved: false, reason: 'expired' })
    expect(second.approval.settled).toBe(false)
    expect(gate.pending().map((approval) => approval.call.tool)).toEqual(['b'])
  })

  it('auto-denies through the real-time backstop after the ttl', async () => {
    const gate = new ApprovalGate({ ttlMs: 20, idGen: () => 'id-1' })
    const { decided } = gate.request(call('t'))
    await expect(decided).resolves.toEqual({ approved: false, reason: 'expired' })
    expect(gate.pending()).toEqual([])
  })

  it('keeps an unexpired request pending across backstop sweeps with an injected clock', async () => {
    const clock = fakeClock(0)
    const gate = new ApprovalGate({ now: clock.now, ttlMs: 10_000, idGen: () => 'id-1' })
    const { approval, decided } = gate.request(call('t'))
    gate.settle(approval.id, { approved: true })
    await expect(decided).resolves.toEqual({ approved: true })
  })
})
