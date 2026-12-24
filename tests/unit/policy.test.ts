import { describe, expect, it } from 'vitest'

import { getArg, matchToolGlob, PolicyEngine, type ArgMatcher, type Rule } from '../../src/index.js'
import type { ToolCall } from '../../src/types.js'

const call = (tool: string, args: Record<string, unknown> = {}): ToolCall => ({ tool, args })

describe('matchToolGlob', () => {
  it('matches exact names', () => {
    expect(matchToolGlob('fs.read', 'fs.read')).toBe(true)
    expect(matchToolGlob('fs.read', 'fs.write')).toBe(false)
  })

  it('matches case-sensitively', () => {
    expect(matchToolGlob('fs.Read', 'fs.read')).toBe(false)
  })

  it('requires exact segment count for literal patterns', () => {
    expect(matchToolGlob('fs.read', 'fs.read.deep')).toBe(false)
    expect(matchToolGlob('fs.read.deep', 'fs.read')).toBe(false)
  })

  it('treats * as exactly one segment', () => {
    expect(matchToolGlob('fs.*', 'fs.read')).toBe(true)
    expect(matchToolGlob('fs.*', 'fs.write')).toBe(true)
    expect(matchToolGlob('fs.*', 'fs.read.deep')).toBe(false)
    expect(matchToolGlob('fs.*', 'fs')).toBe(false)
  })

  it('supports * in the middle of a pattern', () => {
    expect(matchToolGlob('*.read', 'fs.read')).toBe(true)
    expect(matchToolGlob('*.read', 'db.read')).toBe(true)
    expect(matchToolGlob('*.read', 'fs.write')).toBe(false)
  })

  it('treats ** as any number of segments including zero', () => {
    expect(matchToolGlob('http.**', 'http.fetch')).toBe(true)
    expect(matchToolGlob('http.**', 'http.rest.post')).toBe(true)
    expect(matchToolGlob('http.**', 'http')).toBe(true)
    expect(matchToolGlob('http.**', 'fs.fetch')).toBe(false)
  })

  it('supports ** between literal segments', () => {
    expect(matchToolGlob('a.**.z', 'a.b.c.z')).toBe(true)
    expect(matchToolGlob('a.**.z', 'a.z')).toBe(true)
    expect(matchToolGlob('a.**.z', 'a.b.y')).toBe(false)
  })

  it('matches an empty pattern only against an empty name', () => {
    expect(matchToolGlob('', '')).toBe(true)
    expect(matchToolGlob('*', '')).toBe(true)
    expect(matchToolGlob('', 'fs')).toBe(false)
  })
})

describe('getArg', () => {
  const target = call('t', {
    cmd: ['ls', '-la'],
    fs: { path: '/tmp/x', opts: { mode: 'strict' } },
    n: 7,
    empty: null,
  })

  it('resolves top-level keys', () => {
    expect(getArg(target, 'n')).toEqual({ found: true, value: 7 })
  })

  it('resolves nested object paths', () => {
    expect(getArg(target, 'fs.path')).toEqual({ found: true, value: '/tmp/x' })
    expect(getArg(target, 'fs.opts.mode')).toEqual({ found: true, value: 'strict' })
  })

  it('resolves numeric segments for arrays', () => {
    expect(getArg(target, 'cmd.0')).toEqual({ found: true, value: 'ls' })
    expect(getArg(target, 'cmd.1')).toEqual({ found: true, value: '-la' })
  })

  it('reports missing paths as not found', () => {
    expect(getArg(target, 'fs.missing')).toEqual({ found: false, value: undefined })
    expect(getArg(target, 'cmd.9')).toEqual({ found: false, value: undefined })
    expect(getArg(target, 'fs.path.deeper')).toEqual({ found: false, value: undefined })
  })

  it('does not traverse into primitives', () => {
    expect(getArg(target, 'fs.path.length')).toEqual({ found: false, value: undefined })
    expect(getArg(target, 'empty.x')).toEqual({ found: false, value: undefined })
  })

  it('rejects the empty path', () => {
    expect(getArg(target, '').found).toBe(false)
  })
})

describe('PolicyEngine.evaluate', () => {
  it('defaults to deny when no rule matches', () => {
    const engine = new PolicyEngine([])
    const decision = engine.evaluate(call('fs.read'))
    expect(decision).toEqual({
      effect: 'deny',
      reason: 'no rule matched; default deny',
    })
  })

  it('supports an allow default', () => {
    const engine = new PolicyEngine([], { default: 'allow' })
    const decision = engine.evaluate(call('fs.read'))
    expect(decision.effect).toBe('allow')
    expect(decision.reason).toBe('no rule matched; default allow')
  })

  it('allows exact tool names', () => {
    const engine = new PolicyEngine([{ id: 'r1', effect: 'allow', match: { tools: ['fs.read'] } }])
    expect(engine.evaluate(call('fs.read')).effect).toBe('allow')
    expect(engine.evaluate(call('fs.write')).effect).toBe('deny')
  })

  it('matches tools by glob', () => {
    const engine = new PolicyEngine([{ id: 'r1', effect: 'deny', match: { tools: ['fs.*'] } }])
    expect(engine.evaluate(call('fs.write')).ruleId).toBe('r1')
    expect(engine.evaluate(call('fs.read')).ruleId).toBe('r1')
    expect(engine.evaluate(call('db.write')).effect).toBe('deny')
    expect(engine.evaluate(call('db.write')).ruleId).toBeUndefined()
  })

  it('applies a rule with omitted tools to every tool', () => {
    const engine = new PolicyEngine([{ id: 'r1', effect: 'allow', match: {} }])
    expect(engine.evaluate(call('anything')).effect).toBe('allow')
  })

  it('matches no tool for an explicitly empty tools array', () => {
    const engine = new PolicyEngine([{ id: 'r1', effect: 'allow', match: { tools: [] } }])
    expect(engine.evaluate(call('fs.read')).effect).toBe('deny')
  })

  it('returns the ruleId and a non-empty reason on matches', () => {
    const engine = new PolicyEngine([
      { id: 'ask', effect: 'requireApproval', match: { tools: ['shell.*'] } },
    ])
    const decision = engine.evaluate(call('shell.exec', { cmd: 'ls' }))
    expect(decision.effect).toBe('requireApproval')
    expect(decision.ruleId).toBe('ask')
    expect(decision.reason).toContain('ask')
  })

  it('honors declaration order: first full match wins', () => {
    const engine = new PolicyEngine([
      { id: 'first', effect: 'deny', match: { tools: ['shell.*'] } },
      { id: 'second', effect: 'allow', match: { tools: ['shell.exec'] } },
    ])
    expect(engine.evaluate(call('shell.exec')).ruleId).toBe('first')
    expect(engine.evaluate(call('shell.exec')).effect).toBe('deny')
  })

  it('skips a rule whose args do not match and falls through to the next', () => {
    const engine = new PolicyEngine([
      {
        id: 'guarded-allow',
        effect: 'allow',
        match: { tools: ['fs.read'], args: [{ path: 'fs.mode', operator: 'equals', value: 'ro' }] },
      },
      { id: 'catch-all', effect: 'deny', match: { tools: ['fs.*'] } },
    ])
    expect(engine.evaluate(call('fs.read', { fs: { mode: 'ro' } })).ruleId).toBe('guarded-allow')
    expect(engine.evaluate(call('fs.read', { fs: { mode: 'rw' } })).ruleId).toBe('catch-all')
  })

  describe('arg matchers', () => {
    const withArg = (matcher: ArgMatcher, effect: Rule['effect'] = 'allow') =>
      new PolicyEngine([{ id: 'm', effect, match: { args: [matcher] } }])

    it('equals matches strings, numbers, booleans and null', () => {
      expect(
        withArg({ path: 'a', operator: 'equals', value: 'x' }).evaluate(call('t', { a: 'x' }))
          .effect
      ).toBe('allow')
      expect(
        withArg({ path: 'a', operator: 'equals', value: 1 }).evaluate(call('t', { a: 1 })).effect
      ).toBe('allow')
      expect(
        withArg({ path: 'a', operator: 'equals', value: false }).evaluate(call('t', { a: false }))
          .effect
      ).toBe('allow')
      expect(
        withArg({ path: 'a', operator: 'equals', value: null }).evaluate(call('t', { a: null }))
          .effect
      ).toBe('allow')
      expect(
        withArg({ path: 'a', operator: 'equals', value: 'x' }).evaluate(call('t', { a: 'y' }))
          .effect
      ).toBe('deny')
    })

    it('equals performs deep comparison for objects and arrays', () => {
      expect(
        withArg({ path: 'cfg', operator: 'equals', value: { a: [1, { b: 2 }] } }).evaluate(
          call('t', { cfg: { a: [1, { b: 2 }] } })
        ).effect
      ).toBe('allow')
      expect(
        withArg({ path: 'cfg', operator: 'equals', value: { a: [1, { b: 3 }] } }).evaluate(
          call('t', { cfg: { a: [1, { b: 2 }] } })
        ).effect
      ).toBe('deny')
      expect(
        withArg({ path: 'cfg', operator: 'equals', value: { a: 1, b: 2 } }).evaluate(
          call('t', { cfg: { b: 2, a: 1 } })
        ).effect
      ).toBe('allow')
    })

    it('equals on a missing path never matches', () => {
      expect(
        withArg({ path: 'nope', operator: 'equals', value: 'x' }).evaluate(call('t', {})).effect
      ).toBe('deny')
    })

    it('contains matches substrings of string args', () => {
      const engine = withArg({ path: 'cmd', operator: 'contains', value: 'rm' })
      expect(engine.evaluate(call('t', { cmd: 'rm -rf /' })).effect).toBe('allow')
      expect(engine.evaluate(call('t', { cmd: 'ls -la' })).effect).toBe('deny')
    })

    it('contains matches array members deeply', () => {
      const engine = withArg({ path: 'flags', operator: 'contains', value: '--force' })
      expect(engine.evaluate(call('t', { flags: ['--force', '-v'] })).effect).toBe('allow')
      expect(engine.evaluate(call('t', { flags: ['-v'] })).effect).toBe('deny')
    })

    it('contains does not match non-string non-array args', () => {
      const engine = withArg({ path: 'n', operator: 'contains', value: '4' })
      expect(engine.evaluate(call('t', { n: 42 })).effect).toBe('deny')
    })

    it('startsWith matches string prefixes', () => {
      const engine = withArg({ path: 'path', operator: 'startsWith', value: '/tmp/' })
      expect(engine.evaluate(call('t', { path: '/tmp/ok' })).effect).toBe('allow')
      expect(engine.evaluate(call('t', { path: '/etc/passwd' })).effect).toBe('deny')
    })

    it('startsWith does not match non-string args', () => {
      const engine = withArg({ path: 'n', operator: 'startsWith', value: '1' })
      expect(engine.evaluate(call('t', { n: 123 })).effect).toBe('deny')
    })

    it('matches applies a regex source to string args', () => {
      const engine = withArg({ path: 'cmd', operator: 'matches', value: '^rm\\s' })
      expect(engine.evaluate(call('t', { cmd: 'rm -rf /' })).effect).toBe('allow')
      expect(engine.evaluate(call('t', { cmd: 'echo rm' })).effect).toBe('deny')
    })

    it('matches does not apply regexes to non-string args', () => {
      const engine = withArg({ path: 'n', operator: 'matches', value: '\\d' })
      expect(engine.evaluate(call('t', { n: 123 })).effect).toBe('deny')
    })

    it('treats an invalid regex as no-match and records a warning', () => {
      const engine = withArg({ path: 'cmd', operator: 'matches', value: '([unclosed' })
      expect(engine.evaluate(call('t', { cmd: 'anything' })).effect).toBe('deny')
      expect(engine.lastWarnings).toHaveLength(1)
      expect(engine.lastWarnings[0]).toContain('invalid regex')
      expect(engine.lastWarnings[0]).toContain('cmd')
    })

    it('resets lastWarnings on every evaluate call', () => {
      const engine = withArg({ path: 'cmd', operator: 'matches', value: '([bad' })
      engine.evaluate(call('t', { cmd: 'x' }))
      expect(engine.lastWarnings).toHaveLength(1)
      engine.evaluate(call('t', { cmd: 'x' }))
      expect(engine.lastWarnings).toHaveLength(1)
      engine.evaluate(call('t', {}))
      expect(engine.lastWarnings).toHaveLength(0)
    })

    it('requires every matcher in a conjunction to match', () => {
      const engine = new PolicyEngine([
        {
          id: 'both',
          effect: 'allow',
          match: {
            args: [
              { path: 'a', operator: 'equals', value: 1 },
              { path: 'b', operator: 'equals', value: 2 },
            ],
          },
        },
      ])
      expect(engine.evaluate(call('t', { a: 1, b: 2 })).effect).toBe('allow')
      expect(engine.evaluate(call('t', { a: 1, b: 3 })).effect).toBe('deny')
    })

    it('treats an empty args array as no constraint (vacuous truth)', () => {
      const engine = new PolicyEngine([{ id: 'r', effect: 'allow', match: { args: [] } }])
      expect(engine.evaluate(call('t', {})).effect).toBe('allow')
    })

    it('matches matchers against array-indexed paths', () => {
      const engine = new PolicyEngine([
        {
          id: 'deny-rm',
          effect: 'deny',
          match: { args: [{ path: 'cmd.0', operator: 'equals', value: 'rm' }] },
        },
        { id: 'allow-rest', effect: 'allow', match: {} },
      ])
      expect(engine.evaluate(call('shell.exec', { cmd: ['rm', '-rf'] })).effect).toBe('deny')
      expect(engine.evaluate(call('shell.exec', { cmd: ['ls', '-la'] })).effect).toBe('allow')
    })
  })
})
