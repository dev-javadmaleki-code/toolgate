/**
 * SSRF guard for URLs supplied by (potentially injected) tool arguments.
 *
 * `EgressControl` never performs network I/O — it only *decides* whether a
 * URL may be fetched. Decisions cover: scheme allow-list, host block globs
 * (which win over allows), host allow globs, a private/reserved address guard
 * for IPv4/IPv6 literals (including non-decimal IPv4 encodings such as
 * `0x7f000001`, `2130706433`, `0177.0.0.1`), and port restrictions.
 *
 * @module
 */

/** Options for {@link EgressControl}. */
export interface EgressControlOptions {
  /** Host patterns that always deny (win over `allowedHosts`). */
  blockedHosts?: string[]
  /** When non-empty, a host must match one of these patterns to be allowed. */
  allowedHosts?: string[]
  /** Allowed URL schemes. Default: `['https']`. */
  schemes?: string[]
  /** Deny private/reserved address literals and `localhost`. Default: `true`. */
  blockPrivateRanges?: boolean
  /** When non-empty, an explicitly specified port must be in this list. */
  allowedPorts?: number[]
}

/** Result of {@link EgressControl.checkUrl}. */
export interface EgressCheckResult {
  /** Whether the URL may be fetched. */
  allowed: boolean
  /** Human-readable decision reason (safe to audit). */
  reason: string
  /** Parsed hostname (absent when the URL could not be parsed). */
  host?: string
  /** Parsed scheme without colon (absent when the URL could not be parsed). */
  scheme?: string
}

/**
 * Parse an IPv4 literal, accepting non-decimal encodings.
 *
 * Each dot-part is parsed with radix detection — `0x` prefix → hex, leading
 * `0` (length > 1) → octal, otherwise decimal. 1–4 parts are supported with
 * classic `inet_aton` semantics (`127.1` → 127.0.0.1, `0x7f000001` →
 * 127.0.0.1, `2130706433` → 127.0.0.1). Returns the four octets, or `null`
 * when the host is not an all-numeric IPv4 form (i.e. it is a name).
 */
export function parseIPv4(host: string): number[] | null {
  const parts = host.split('.')
  if (parts.length < 1 || parts.length > 4) return null
  const values: number[] = []
  for (const part of parts) {
    if (part === '' || !/^(0[xX][0-9a-fA-F]+|[0-9]+)$/.test(part)) return null
    const radix = /^0[xX]/.test(part) ? 16 : part.length > 1 && part[0] === '0' ? 8 : 10
    const value = parseInt(part, radix)
    if (!Number.isFinite(value)) return null
    values.push(value)
  }
  const n = values.length
  const last = values[n - 1] as number
  const maxForLast = [0xffffffff, 0xffffff, 0xffff, 255][n - 1] as number
  if (last > maxForLast) return null
  const heads = values.slice(0, -1)
  if (heads.some((value) => value > 255)) return null
  const a = (values[0] as number) >>> 0
  if (n === 4) return [a, values[1] as number, values[2] as number, last]
  if (n === 3) return [a, heads[1] as number, (last >> 8) & 0xff, last & 0xff]
  if (n === 2) return [a, (last >> 16) & 0xff, (last >> 8) & 0xff, last & 0xff]
  return [(a >> 24) & 0xff, (a >> 16) & 0xff, (a >> 8) & 0xff, a & 0xff]
}

/**
 * Whether the IPv4 octets fall into a private, reserved or otherwise
 * non-public range: 0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16,
 * 100.64/10 (CGNAT).
 */
export function isPrivateIPv4(parts: number[]): boolean {
  const [a = -1, b = -1] = parts
  if (a === 0 || a === 10 || a === 127) return true
  if (a === 169 && b === 254) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  return false
}

/**
 * Whether the IPv6 literal is loopback, unspecified, unique-local
 * (fc00::/7), link-local (fe80::/10) or IPv4-mapped private. Input may carry
 * brackets (`[::1]`); comparison is case-insensitive.
 */
export function isPrivateIPv6(host: string): boolean {
  const h = host.toLowerCase()
  const unbracketed = h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h
  if (!unbracketed.includes(':')) return false
  if (unbracketed === '::' || unbracketed === '::1' || unbracketed === '0:0:0:0:0:0:0:1') {
    return true
  }
  if (unbracketed.startsWith('fc') || unbracketed.startsWith('fd')) return true
  if (/^fe[89ab]/.test(unbracketed)) return true
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(unbracketed)
  if (mapped) {
    const parts = parseIPv4(mapped[1] as string)
    return parts !== null && isPrivateIPv4(parts)
  }
  return false
}

/**
 * Egress policy for tool-supplied URLs.
 *
 * Checks run in a fixed order: scheme → blocked hosts (always win) →
 * allowed hosts → private/reserved ranges → ports. The hostname is taken
 * from WHATWG `URL` parsing (which already normalizes some odd IPv4 forms;
 * this class re-checks the raw forms too — defense in depth).
 */
export class EgressControl {
  private readonly allowedHosts: string[]
  private readonly blockedHosts: string[]
  private readonly schemes: string[]
  private readonly blockPrivateRanges: boolean
  private readonly allowedPorts: number[] | undefined

  constructor(options: EgressControlOptions = {}) {
    this.allowedHosts = (options.allowedHosts ?? []).map((host) => host.toLowerCase())
    this.blockedHosts = (options.blockedHosts ?? []).map((host) => host.toLowerCase())
    this.schemes = (options.schemes ?? ['https']).map((scheme) => scheme.toLowerCase())
    this.blockPrivateRanges = options.blockPrivateRanges ?? true
    this.allowedPorts = options.allowedPorts
  }

  /**
   * Decide whether `raw` may be fetched. Never throws: unparseable input is
   * denied with reason `'invalid URL'`.
   */
  checkUrl(raw: string): EgressCheckResult {
    let url: URL
    try {
      url = new URL(raw)
    } catch {
      return { allowed: false, reason: 'invalid URL' }
    }
    const scheme = url.protocol.replace(/:$/, '').toLowerCase()
    const host = url.hostname.toLowerCase()
    const base = { host, scheme }

    if (!this.schemes.includes(scheme)) {
      return { ...base, allowed: false, reason: `scheme "${scheme}" is not allowed` }
    }
    if (this.blockedHosts.some((pattern) => this.hostMatches(pattern, host))) {
      return { ...base, allowed: false, reason: `host "${host}" is blocked` }
    }
    if (
      this.allowedHosts.length > 0 &&
      !this.allowedHosts.some((pattern) => this.hostMatches(pattern, host))
    ) {
      return { ...base, allowed: false, reason: `host "${host}" is not in allowedHosts` }
    }
    if (this.blockPrivateRanges) {
      const privateReason = this.privateReason(host)
      if (privateReason !== null) {
        return { ...base, allowed: false, reason: privateReason }
      }
    }
    if (this.allowedPorts !== undefined && this.allowedPorts.length > 0 && url.port !== '') {
      const port = Number(url.port)
      if (!this.allowedPorts.includes(port)) {
        return {
          ...base,
          allowed: false,
          reason: `port ${url.port} is not in allowedPorts`,
        }
      }
    }
    return { ...base, allowed: true, reason: 'allowed' }
  }

  /**
   * Host glob matching: `*` matches one DNS label (a run of non-dot
   * characters). IPv6 hostnames are additionally matched without brackets.
   */
  private hostMatches(pattern: string, host: string): boolean {
    const unbracketed = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host
    return hostMatch(pattern, host) || (unbracketed !== host && hostMatch(pattern, unbracketed))
  }

  private privateReason(host: string): string | null {
    const unbracketed = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host
    if (unbracketed.includes(':')) {
      if (isPrivateIPv6(unbracketed)) {
        return `host "${host}" is a private/reserved IPv6 address`
      }
      return null
    }
    const localhost = host === 'localhost' || host.replace(/\.$/, '') === 'localhost'
    if (localhost) return `host "${host}" resolves to loopback (localhost)`
    const parts = parseIPv4(unbracketed)
    if (parts !== null && isPrivateIPv4(parts)) {
      return `host "${host}" is a private/reserved IPv4 address`
    }
    return null
  }
}

function hostMatch(pattern: string, host: string): boolean {
  if (!pattern.includes('*')) return pattern === host
  const source = pattern
    .split('*')
    .map((chunk) => chunk.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('[^.]*')
  return new RegExp(`^${source}$`).test(host)
}
