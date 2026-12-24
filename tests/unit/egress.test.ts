import { describe, expect, it } from 'vitest'

import {
  EgressControl,
  isPrivateIPv4,
  isPrivateIPv6,
  parseIPv4,
  type EgressControlOptions,
} from '../../src/index.js'

const DENY = { allowed: false }

describe('parseIPv4', () => {
  it('parses decimal dotted quads', () => {
    expect(parseIPv4('1.2.3.4')).toEqual([1, 2, 3, 4])
    expect(parseIPv4('127.0.0.1')).toEqual([127, 0, 0, 1])
  })

  it('parses hexadecimal parts', () => {
    expect(parseIPv4('0x7f.0.0.1')).toEqual([127, 0, 0, 1])
    expect(parseIPv4('0x7f000001')).toEqual([127, 0, 0, 1])
  })

  it('parses pure-integer encodings', () => {
    expect(parseIPv4('2130706433')).toEqual([127, 0, 0, 1])
  })

  it('parses octal parts with a leading zero', () => {
    expect(parseIPv4('0177.0.0.1')).toEqual([127, 0, 0, 1])
  })

  it('parses short forms with inet_aton semantics', () => {
    expect(parseIPv4('127.1')).toEqual([127, 0, 0, 1])
    expect(parseIPv4('10.1.1')).toEqual([10, 1, 0, 1])
  })

  it('returns null for names and malformed input', () => {
    expect(parseIPv4('example.com')).toBeNull()
    expect(parseIPv4('1.2.3.4.5')).toBeNull()
    expect(parseIPv4('')).toBeNull()
    expect(parseIPv4('1.2.3.')).toBeNull()
    expect(parseIPv4('a.b.c.d')).toBeNull()
  })

  it('returns null when a part overflows its byte budget', () => {
    expect(parseIPv4('1.2.3.256')).toBeNull()
    expect(parseIPv4('1.2.65536')).toBeNull()
    expect(parseIPv4('0x100000000')).toBeNull()
  })
})

describe('isPrivateIPv4', () => {
  it('flags each blocked range', () => {
    expect(isPrivateIPv4([0, 0, 0, 0])).toBe(true) // 0/8
    expect(isPrivateIPv4([10, 0, 0, 1])).toBe(true) // 10/8
    expect(isPrivateIPv4([127, 0, 0, 1])).toBe(true) // 127/8
    expect(isPrivateIPv4([169, 254, 169, 254])).toBe(true) // 169.254/16
    expect(isPrivateIPv4([172, 16, 0, 1])).toBe(true) // 172.16/12 lower edge
    expect(isPrivateIPv4([172, 31, 255, 255])).toBe(true) // 172.16/12 upper edge
    expect(isPrivateIPv4([192, 168, 1, 1])).toBe(true) // 192.168/16
    expect(isPrivateIPv4([100, 64, 0, 1])).toBe(true) // 100.64/10 lower edge
    expect(isPrivateIPv4([100, 127, 255, 254])).toBe(true) // 100.64/10 upper edge
  })

  it('allows public addresses just outside the ranges', () => {
    expect(isPrivateIPv4([8, 8, 8, 8])).toBe(false)
    expect(isPrivateIPv4([1, 1, 1, 1])).toBe(false)
    expect(isPrivateIPv4([172, 32, 0, 1])).toBe(false)
    expect(isPrivateIPv4([172, 15, 255, 255])).toBe(false)
    expect(isPrivateIPv4([100, 128, 0, 1])).toBe(false)
    expect(isPrivateIPv4([100, 63, 255, 255])).toBe(false)
    expect(isPrivateIPv4([192, 169, 0, 1])).toBe(false)
    expect(isPrivateIPv4([11, 0, 0, 1])).toBe(false)
  })
})

describe('isPrivateIPv6', () => {
  it('flags loopback, unique-local and link-local', () => {
    expect(isPrivateIPv6('::1')).toBe(true)
    expect(isPrivateIPv6('[::1]')).toBe(true)
    expect(isPrivateIPv6('0:0:0:0:0:0:0:1')).toBe(true)
    expect(isPrivateIPv6('::')).toBe(true)
    expect(isPrivateIPv6('fc00::1')).toBe(true)
    expect(isPrivateIPv6('fd12:3456::1')).toBe(true)
    expect(isPrivateIPv6('fe80::1')).toBe(true)
    expect(isPrivateIPv6('febf::1')).toBe(true)
  })

  it('flags IPv4-mapped private addresses', () => {
    expect(isPrivateIPv6('::ffff:127.0.0.1')).toBe(true)
    expect(isPrivateIPv6('::ffff:10.0.0.1')).toBe(true)
    expect(isPrivateIPv6('::ffff:8.8.8.8')).toBe(false)
  })

  it('allows public IPv6', () => {
    expect(isPrivateIPv6('2001:db8::1')).toBe(false)
    expect(isPrivateIPv6('2606:4700::1111')).toBe(false)
    expect(isPrivateIPv6('fe00::1')).toBe(false)
    expect(isPrivateIPv6('ff00::1')).toBe(false)
  })

  it('requires a colon (non-IPv6 input is simply not private)', () => {
    expect(isPrivateIPv6('example.com')).toBe(false)
    expect(isPrivateIPv6('127.0.0.1')).toBe(false)
  })

  it('is case-insensitive', () => {
    expect(isPrivateIPv6('FE80::1')).toBe(true)
    expect(isPrivateIPv6('FC00::1')).toBe(true)
  })
})

describe('EgressControl.checkUrl — SSRF table', () => {
  const egress = (options?: EgressControlOptions) => new EgressControl(options)

  it('allows a plain https URL with defaults', () => {
    const result = egress().checkUrl('https://api.example.com/v1/data')
    expect(result).toMatchObject({
      allowed: true,
      host: 'api.example.com',
      scheme: 'https',
    })
  })

  it.each([
    ['http://example.com/', 'scheme'],
    ['ftp://example.com/file', 'scheme'],
  ])('denies %s by scheme policy', (raw) => {
    const result = egress().checkUrl(raw)
    expect(result.allowed).toBe(false)
    expect(result.reason).toContain('scheme')
    expect(result.host).toBe('example.com')
  })

  it.each([
    'https://127.0.0.1/',
    'https://10.0.0.1/',
    'https://192.168.1.1/',
    'https://172.16.0.1/',
    'https://169.254.169.254/latest/meta-data/',
    'https://100.64.0.1/',
    'https://0.0.0.0/',
    'https://[::1]/x',
    'https://[fe80::1]/x',
    'https://[fc00::1]/x',
    'https://localhost/x',
    'https://LOCALHOST/x',
    'https://0x7f000001/x',
    'https://2130706433/x',
    'https://0177.0.0.1/x',
    'https://127.1/x',
  ])('denies private/loopback target %s', (raw) => {
    const result = egress().checkUrl(raw)
    expect(result).toMatchObject(DENY)
    expect(result.reason).toMatch(/private|loopback/)
  })

  it('allows a public IP literal', () => {
    expect(egress().checkUrl('https://8.8.8.8/dns-query').allowed).toBe(true)
  })

  it('denies unparseable input', () => {
    const result = egress().checkUrl('not a url')
    expect(result).toEqual({ allowed: false, reason: 'invalid URL' })
    expect(egress().checkUrl('http://[::1').allowed).toBe(false)
  })

  it('blockedHosts win over allowedHosts', () => {
    const control = egress({
      allowedHosts: ['api.example.com', 'evil.example.com'],
      blockedHosts: ['evil.example.com'],
    })
    expect(control.checkUrl('https://evil.example.com/x')).toMatchObject({
      allowed: false,
      reason: expect.stringContaining('blocked'),
    })
    expect(control.checkUrl('https://api.example.com/x').allowed).toBe(true)
  })

  it('blocks by glob patterns', () => {
    const control = egress({ blockedHosts: ['*.evil.com'] })
    expect(control.checkUrl('https://x.evil.com/').allowed).toBe(false)
    expect(control.checkUrl('https://evil.com/').allowed).toBe(true)
  })

  it('requires a host match when allowedHosts is non-empty', () => {
    const control = egress({ allowedHosts: ['api.example.com'] })
    const result = control.checkUrl('https://other.example.org/x')
    expect(result).toMatchObject({ allowed: false, host: 'other.example.org' })
    expect(result.reason).toContain('allowedHosts')
    expect(control.checkUrl('https://api.example.com/x').allowed).toBe(true)
  })

  it('matches allowedHosts globs as single DNS labels', () => {
    const control = egress({ allowedHosts: ['*.internal.local'] })
    expect(control.checkUrl('https://db.internal.local/x').allowed).toBe(true)
    expect(control.checkUrl('https://internal.local/x').allowed).toBe(false)
    expect(control.checkUrl('https://a.b.internal.local/x').allowed).toBe(false)
  })

  it('allows any host when allowedHosts is empty (still private-guarded)', () => {
    const control = egress({ allowedHosts: [] })
    expect(control.checkUrl('https://anywhere.example.net/x').allowed).toBe(true)
    expect(control.checkUrl('https://10.0.0.1/x').allowed).toBe(false)
  })

  it('allows any host when allowedHosts is omitted (still private-guarded)', () => {
    const control = egress()
    expect(control.checkUrl('https://anywhere.example.net/x').allowed).toBe(true)
    expect(control.checkUrl('https://192.168.0.1/x').allowed).toBe(false)
  })

  it('restricts ports when allowedPorts is set', () => {
    const control = egress({ allowedHosts: ['api.example.com'], allowedPorts: [443, 8443] })
    expect(control.checkUrl('https://api.example.com:8443/x').allowed).toBe(true)
    const denied = control.checkUrl('https://api.example.com:9999/x')
    expect(denied.allowed).toBe(false)
    expect(denied.reason).toContain('port')
  })

  it('ignores implicit default ports', () => {
    const control = egress({ allowedPorts: [8443] })
    expect(control.checkUrl('https://api.example.com/x').allowed).toBe(true)
    expect(control.checkUrl('https://api.example.com:443/x').allowed).toBe(true)
  })

  it('allows any port when allowedPorts is omitted', () => {
    expect(egress().checkUrl('https://api.example.com:9999/x').allowed).toBe(true)
  })

  it('supports extra schemes when configured', () => {
    const control = egress({ schemes: ['https', 'http'] })
    expect(control.checkUrl('http://example.com/x').allowed).toBe(true)
    expect(control.checkUrl('ws://example.com/x').allowed).toBe(false)
  })

  it('can disable the private-range guard', () => {
    const control = egress({ blockPrivateRanges: false })
    expect(control.checkUrl('https://127.0.0.1/x').allowed).toBe(true)
    expect(control.checkUrl('https://localhost/x').allowed).toBe(true)
    expect(control.checkUrl('https://8.8.8.8/x').allowed).toBe(true)
  })

  it('still applies the private guard with an allow-list', () => {
    const control = egress({ allowedHosts: ['10.0.0.1'] })
    expect(control.checkUrl('https://10.0.0.1/x').allowed).toBe(false)
  })

  it('reports host and scheme on deny results for auditability', () => {
    const result = egress().checkUrl('https://127.0.0.1:8443/x')
    expect(result.host).toBe('127.0.0.1')
    expect(result.scheme).toBe('https')
  })
})
