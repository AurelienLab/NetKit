// Detection of a lookup target (domain, IP address or AS number), mirroring the Go
// whois parseQuery: shared by the whois mock, the OSINT map and its mock.

import type { WhoisKind } from './types'

export type TargetKind = WhoisKind

export const TARGET_KIND_LABEL: Record<TargetKind, string> = { domain: 'Domaine', ip: 'Adresse IP', asn: 'ASN' }

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/

function isIPv6(s: string): boolean {
  const addr = s.replace(/%.*$/, '')
  if (!addr.includes(':') || !/^[0-9a-f:.]+$/i.test(addr)) return false
  const halves = addr.split('::')
  if (halves.length > 2) return false
  const groups = halves.flatMap((h) => (h === '' ? [] : h.split(':')))
  let count = 0
  for (const [i, g] of groups.entries()) {
    if (i === groups.length - 1 && g.includes('.')) {
      if (!IPV4.test(g)) return false
      count += 2
    } else if (/^[0-9a-f]{1,4}$/i.test(g)) count++
    else return false
  }
  return halves.length === 2 ? count < 8 : count === 8
}

/** True for a textual IPv4 or IPv6 address (brackets around IPv6 accepted). */
export function isIP(s: string): boolean {
  const q = s.trim().replace(/^\[|\]$/g, '')
  return IPV4.test(q) || isIPv6(q)
}

/** AS number from "AS13335", "as13335" or "13335"; null otherwise. */
export function parseASN(s: string): number | null {
  let q = s.trim()
  if (q.length > 2 && q.slice(0, 2).toLowerCase() === 'as') q = q.slice(2)
  if (!/^\d{1,10}$/.test(q)) return null
  const n = Number(q)
  return n <= 0xffffffff ? n : null
}

/** Kind of a target, like the backend: IP first, then AS number, otherwise domain. */
export function detectTargetKind(s: string): TargetKind {
  if (isIP(s)) return 'ip'
  if (parseASN(s) !== null) return 'asn'
  return 'domain'
}

/** Canonical form of a target: "AS<n>" for an ASN, address without brackets for an IP, lower-case domain. */
export function normalizeTarget(s: string): string {
  const q = s.trim()
  switch (detectTargetKind(q)) {
    case 'ip':
      return q.replace(/^\[|\]$/g, '')
    case 'asn':
      return `AS${parseASN(q)}`
    default:
      return q.toLowerCase().replace(/\.$/, '')
  }
}
