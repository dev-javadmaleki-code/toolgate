import { describe, expect, it } from 'vitest'

import { propagateResult, TaintRegistry } from '../../src/index.js'

describe('TaintRegistry', () => {
  it('marks and reads a single argument path', () => {
    const registry = new TaintRegistry()
    registry.markArg('call-1', 'cmd', 'llm')
    expect(registry.taintOf('call-1', 'cmd')).toEqual(['llm'])
  })

  it('accumulates multiple sources on the same path in insertion order', () => {
    const registry = new TaintRegistry()
    registry.markArg('call-1', 'cmd', 'llm')
    registry.markArg('call-1', 'cmd', 'tool')
    registry.markArg('call-1', 'cmd', 'llm')
    expect(registry.taintOf('call-1', 'cmd')).toEqual(['llm', 'tool'])
  })

  it('keeps marks scoped per call id', () => {
    const registry = new TaintRegistry()
    registry.markArg('call-1', 'cmd', 'llm')
    expect(registry.taintOf('call-2', 'cmd')).toEqual([])
  })

  it('returns an empty array for unknown call ids and paths', () => {
    const registry = new TaintRegistry()
    expect(registry.taintOf('ghost', 'cmd')).toEqual([])
    expect(registry.taintOfCall('ghost')).toEqual({})
  })

  it('bulk-marks a call from a record of sources', () => {
    const registry = new TaintRegistry()
    registry.markCall('call-1', { cmd: 'llm', 'opts.mode': 'user' })
    expect(registry.taintOf('call-1', 'cmd')).toEqual(['llm'])
    expect(registry.taintOf('call-1', 'opts.mode')).toEqual(['user'])
  })

  it('reads all marked paths of a call', () => {
    const registry = new TaintRegistry()
    registry.markArg('call-1', 'cmd', 'llm')
    registry.markArg('call-1', 'path', 'user')
    registry.markArg('call-2', 'cmd', 'trusted')
    expect(registry.taintOfCall('call-1')).toEqual({ cmd: ['llm'], path: ['user'] })
  })

  it('returns copies from taintOf and taintOfCall', () => {
    const registry = new TaintRegistry()
    registry.markArg('call-1', 'cmd', 'llm')
    const sources = registry.taintOf('call-1', 'cmd')
    sources.push('trusted')
    expect(registry.taintOf('call-1', 'cmd')).toEqual(['llm'])
    const all = registry.taintOfCall('call-1')
    all.cmd?.push('trusted')
    expect(registry.taintOf('call-1', 'cmd')).toEqual(['llm'])
  })

  it('clears marks for a single call', () => {
    const registry = new TaintRegistry()
    registry.markArg('call-1', 'cmd', 'llm')
    registry.markArg('call-2', 'cmd', 'llm')
    registry.clear('call-1')
    expect(registry.taintOf('call-1', 'cmd')).toEqual([])
    expect(registry.taintOf('call-2', 'cmd')).toEqual(['llm'])
  })

  it('clears the whole registry when no call id is given', () => {
    const registry = new TaintRegistry()
    registry.markArg('call-1', 'cmd', 'llm')
    registry.markArg('call-2', 'cmd', 'llm')
    registry.clear()
    expect(registry.taintOfCall('call-1')).toEqual({})
    expect(registry.taintOfCall('call-2')).toEqual({})
  })
})

describe('propagateResult', () => {
  it('marks every string value in a nested object result', () => {
    const registry = new TaintRegistry()
    propagateResult(
      'call-1',
      { files: [{ name: 'a.txt', size: 10 }], note: 'hello', count: 3 },
      registry
    )
    expect(registry.taintOf('call-1', 'files.0.name')).toEqual(['tool'])
    expect(registry.taintOf('call-1', 'note')).toEqual(['tool'])
    expect(registry.taintOf('call-1', 'count')).toEqual([])
    expect(registry.taintOf('call-1', 'files.0.size')).toEqual([])
  })

  it('marks array elements by numeric index', () => {
    const registry = new TaintRegistry()
    propagateResult('call-1', ['alpha', 42, ['beta']], registry)
    expect(registry.taintOf('call-1', '0')).toEqual(['tool'])
    expect(registry.taintOf('call-1', '1')).toEqual([])
    expect(registry.taintOf('call-1', '2.0')).toEqual(['tool'])
  })

  it('marks a bare string result under the empty path', () => {
    const registry = new TaintRegistry()
    propagateResult('call-1', 'tool output', registry)
    expect(registry.taintOf('call-1', '')).toEqual(['tool'])
  })

  it('marks nothing for non-string scalar results', () => {
    const registry = new TaintRegistry()
    propagateResult('call-1', 42, registry)
    propagateResult('call-2', true, registry)
    propagateResult('call-3', null, registry)
    propagateResult('call-4', { n: 1, b: false, z: null }, registry)
    expect(registry.taintOfCall('call-1')).toEqual({})
    expect(registry.taintOfCall('call-4')).toEqual({})
  })

  it('only ever applies the tool source', () => {
    const registry = new TaintRegistry()
    registry.markArg('call-1', 'note', 'user')
    propagateResult('call-1', { note: 'from result' }, registry)
    expect(registry.taintOf('call-1', 'note')).toEqual(['user', 'tool'])
  })

  it('survives circular references without hanging', () => {
    const registry = new TaintRegistry()
    const cyclic: Record<string, unknown> = { name: 'a' }
    cyclic.self = cyclic
    const cyclicArray: unknown[] = ['x']
    cyclicArray.push(cyclicArray)
    propagateResult('call-1', { cyclic, cyclicArray }, registry)
    expect(registry.taintOf('call-1', 'cyclic.name')).toEqual(['tool'])
    expect(registry.taintOf('call-1', 'cyclicArray.0')).toEqual(['tool'])
  })

  it('is keyed under the originating call id, not the next call', () => {
    const registry = new TaintRegistry()
    propagateResult('call-1', { out: 'x' }, registry)
    expect(registry.taintOfCall('call-2')).toEqual({})
    expect(registry.taintOf('call-1', 'out')).toEqual(['tool'])
  })
})
