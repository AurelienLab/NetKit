// Typed facade over the Wails bindings (window.go.main.App.*) and runtime events.
// When the page runs outside Wails (plain browser via `npm run dev`), a full mock is used instead.

import type {
  CIDRInfo,
  Config,
  DNSRecord,
  DNSReport,
  DNSResult,
  DNSRun,
  DNSState,
  DNSTypeResult,
  EventMap,
  EventName,
  HTTPHop,
  HTTPOptions,
  HTTPReport,
  MonitorInfo,
  OSINTEdge,
  OSINTGraph,
  OSINTNode,
  OSINTOptions,
  OSINTSource,
  OsintProgressEvent,
  Packet,
  PingProto,
  PingStats,
  PortResult,
  PortState,
  Resolver,
  ScanReport,
  SecurityHeaders,
  TLSCert,
  TLSReport,
  UpdateInfo,
  WhoisReport,
} from './types'
import { num, pct } from './format'
import { detectTargetKind, normalizeTarget, parseASN } from './target'

export interface Backend {
  GetVersion(): Promise<string>
  GetConfig(): Promise<Config>
  SaveConfig(cfg: Config): Promise<void>
  TestNotification(): Promise<void>

  ListMonitors(): Promise<MonitorInfo[]>
  StopMonitor(id: string): Promise<void>
  RemoveMonitor(id: string): Promise<void>

  DNSResolvers(): Promise<Resolver[]>
  DNSQuery(domain: string, qtype: string, expected: string): Promise<DNSRun>
  DNSStartMonitor(domain: string, qtype: string, expected: string, intervalSec: number): Promise<MonitorInfo>
  DNSLastRun(monitorID: string): Promise<DNSRun>

  PingStart(target: string, intervalMs: number, proto: PingProto, port: number): Promise<MonitorInfo>
  PingStats(monitorID: string): Promise<PingStats>

  CheckUpdate(): Promise<UpdateInfo>
  ApplyUpdate(): Promise<void>

  /** resolverAddr "" = Cloudflare 1.1.1.1. */
  DNSInspect(domain: string, resolverAddr: string): Promise<DNSReport>
  /** Domain, IP or "AS13335". */
  WhoisLookup(query: string): Promise<WhoisReport>
  /** port 0 = 443, serverName "" = host. */
  TLSInspect(host: string, port: number, serverName: string): Promise<TLSReport>

  /** Active tools (v0.3.0): they open connections to the target, on explicit user action only. */
  HTTPInspect(rawURL: string, opts: HTTPOptions): Promise<HTTPReport>
  /** Pure computation, no network. */
  CIDRInfo(input: string): Promise<CIDRInfo>
  /** At most 1024 subnets. */
  CIDRSplit(cidr: string, newPrefix: number): Promise<string[]>
  /** Blocks until the end or cancellation; progress through `ports:progress`. */
  PortScan(scanId: string, host: string, portSpec: string, timeoutMs: number): Promise<ScanReport>
  PortScanCancel(scanId: string): Promise<void>

  /**
   * Passive OSINT map (v0.4.0, from an IP or ASN since v0.5.0): `target` is a domain, an IP or "AS<n>".
   * Blocks until the end or cancellation, 240 s max; progress through `osint:progress`.
   */
  OSINTMap(runId: string, target: string, opts: OSINTOptions): Promise<OSINTGraph>
  OSINTCancel(runId: string): Promise<void>
}

type Handler<E extends EventName> = (data: EventMap[E]) => void

export interface Events {
  /** Subscribes to an event; returns an unsubscribe function. */
  on<E extends EventName>(name: E, handler: Handler<E>): () => void
}

/** Error message from a rejected promise (Wails rejects with a plain string). */
export function errorMessage(e: unknown): string {
  if (typeof e === 'string') return e
  if (e instanceof Error) return e.message
  return String(e)
}

/* ------------------------------------------------------------------ */
/* Wails                                                              */
/* ------------------------------------------------------------------ */

type AnyFn = (...args: unknown[]) => unknown
type WailsWindow = Window & {
  go?: { main?: { App?: Record<string, AnyFn> } }
  runtime?: Record<string, AnyFn>
}

const w = window as WailsWindow

export const isWails = !!w.go?.main?.App

// Generated bindings, loaded lazily. import.meta.glob resolves to an empty object when
// frontend/wailsjs does not exist yet, so the build never depends on it.
const appModules = import.meta.glob('../../wailsjs/go/main/App.js')
const runtimeModules = import.meta.glob('../../wailsjs/runtime/runtime.js')

let bindingsPromise: Promise<Record<string, AnyFn>> | null = null
let runtimePromise: Promise<Record<string, AnyFn>> | null = null

function loadFirst(mods: Record<string, () => Promise<unknown>>): Promise<Record<string, AnyFn>> {
  const loader = Object.values(mods)[0]
  if (!loader) return Promise.resolve({})
  return loader()
    .then((m) => m as Record<string, AnyFn>)
    .catch(() => ({}))
}

async function callWails<T>(method: string, ...args: unknown[]): Promise<T> {
  bindingsPromise ??= loadFirst(appModules)
  const bindings = await bindingsPromise
  // Prefer the generated binding; fall back to the raw object if bindings are not regenerated yet.
  const fn = bindings[method] ?? w.go?.main?.App?.[method]
  if (!fn) throw new Error(`méthode indisponible : ${method}`)
  return (await fn(...args)) as T
}

function wailsBackend(): Backend {
  const call =
    <T>(method: string) =>
    (...args: unknown[]) =>
      callWails<T>(method, ...args)
  return {
    GetVersion: call('GetVersion'),
    GetConfig: call('GetConfig'),
    SaveConfig: call('SaveConfig'),
    TestNotification: call('TestNotification'),
    ListMonitors: async () => (await callWails<MonitorInfo[] | null>('ListMonitors')) ?? [],
    StopMonitor: call('StopMonitor'),
    RemoveMonitor: call('RemoveMonitor'),
    DNSResolvers: async () => (await callWails<Resolver[] | null>('DNSResolvers')) ?? [],
    DNSQuery: call('DNSQuery'),
    DNSStartMonitor: call('DNSStartMonitor'),
    DNSLastRun: call('DNSLastRun'),
    PingStart: call('PingStart'),
    PingStats: call('PingStats'),
    CheckUpdate: call('CheckUpdate'),
    ApplyUpdate: call('ApplyUpdate'),
    DNSInspect: call('DNSInspect'),
    WhoisLookup: call('WhoisLookup'),
    TLSInspect: call('TLSInspect'),
    HTTPInspect: async (rawURL: string, opts: HTTPOptions) => {
      const r = await callWails<HTTPReport>('HTTPInspect', rawURL, opts)
      return { ...r, hops: r.hops ?? [] }
    },
    CIDRInfo: call('CIDRInfo'),
    CIDRSplit: async (cidr: string, newPrefix: number) =>
      (await callWails<string[] | null>('CIDRSplit', cidr, newPrefix)) ?? [],
    PortScan: async (scanId: string, host: string, portSpec: string, timeoutMs: number) => {
      const r = await callWails<ScanReport>('PortScan', scanId, host, portSpec, timeoutMs)
      return { ...r, results: r.results ?? [] }
    },
    PortScanCancel: call('PortScanCancel'),
    OSINTMap: async (runId: string, target: string, opts: OSINTOptions) =>
      normalizeGraph(await callWails<OSINTGraph>('OSINTMap', runId, target, opts)),
    OSINTCancel: call('OSINTCancel'),
  } as Backend
}

/** Go nil slices and maps arrive as null. */
function normalizeGraph(g: OSINTGraph): OSINTGraph {
  return {
    ...g,
    nodes: (g.nodes ?? []).map((n) => ({ ...n, sources: n.sources ?? [], data: n.data ?? {} })),
    edges: g.edges ?? [],
    sources: g.sources ?? [],
    target: g.target || g.domain,
    kind: g.kind || 'domain',
    limits: g.limits ?? [],
    extensions: g.extensions ?? [],
  }
}

async function runtimeFn(name: string): Promise<AnyFn | undefined> {
  runtimePromise ??= loadFirst(runtimeModules)
  const rt = await runtimePromise
  return rt[name] ?? w.runtime?.[name]
}

/** Copies text to the clipboard: Wails runtime under Wails, navigator.clipboard otherwise. */
export async function clipboardSet(text: string): Promise<void> {
  if (isWails) {
    const fn = await runtimeFn('ClipboardSetText')
    if (fn) {
      const ok = await fn(text)
      if (ok === false) throw new Error('le presse-papiers a refusé le texte')
      return
    }
  }
  try {
    if (!navigator.clipboard) throw new Error('presse-papiers indisponible')
    await navigator.clipboard.writeText(text)
  } catch (e) {
    // Permission denied or insecure context: legacy copy through a hidden textarea.
    if (!legacyCopy(text)) throw e
  }
}

function legacyCopy(text: string): boolean {
  const ta = document.createElement('textarea')
  ta.value = text
  ta.setAttribute('readonly', '')
  ta.style.cssText = 'position:fixed;top:-1000px;opacity:0'
  document.body.appendChild(ta)
  ta.select()
  let ok = false
  try {
    ok = document.execCommand('copy')
  } catch {
    ok = false
  }
  ta.remove()
  return ok
}

/** Opens a URL in the system browser (Wails) or a new tab. */
export async function openURL(url: string): Promise<void> {
  if (isWails) {
    const fn = await runtimeFn('BrowserOpenURL')
    if (fn) {
      fn(url)
      return
    }
  }
  window.open(url, '_blank', 'noopener')
}

function wailsEvents(): Events {
  return {
    on(name, handler) {
      let active = true
      const wrapped = (...data: unknown[]) => {
        if (active) handler(data[0] as never)
      }
      void runtimeFn('EventsOnMultiple').then((onMultiple) => {
        if (onMultiple) onMultiple(name, wrapped, -1)
      })
      // Wails v2 EventsOff removes every listener of an event; we only deactivate ours.
      return () => {
        active = false
      }
    },
  }
}

/* ------------------------------------------------------------------ */
/* Mock                                                               */
/* ------------------------------------------------------------------ */

const MOCK_RESOLVERS: Resolver[] = [
  { name: 'Cloudflare', addr: '1.1.1.1', country: 'Anycast' },
  { name: 'Google', addr: '8.8.8.8', country: 'Anycast' },
  { name: 'Quad9', addr: '9.9.9.9', country: 'Anycast' },
  { name: 'OpenDNS', addr: '208.67.222.222', country: 'Anycast' },
  { name: 'AdGuard', addr: '94.140.14.14', country: 'Chypre' },
  { name: 'DNS.SB', addr: '185.222.222.222', country: 'Anycast' },
  { name: 'Level3', addr: '4.2.2.2', country: 'États-Unis' },
  { name: 'Comodo', addr: '8.26.56.26', country: 'États-Unis' },
  { name: 'CleanBrowsing', addr: '185.228.168.9', country: 'Anycast' },
  { name: 'Orange', addr: '80.10.246.2', country: 'France' },
  { name: 'Free', addr: '212.27.40.240', country: 'France' },
  { name: 'SFR', addr: '109.0.66.10', country: 'France' },
  { name: 'Bouygues', addr: '194.158.122.10', country: 'France' },
  { name: 'Hurricane Electric', addr: '74.82.42.42', country: 'Anycast' },
  { name: 'Yandex', addr: '77.88.8.8', country: 'Russie' },
  { name: 'OpenNIC', addr: '94.247.43.254', country: 'Pays-Bas' },
  { name: 'Telstra', addr: '139.130.4.5', country: 'Australie' },
  { name: 'NTT', addr: '129.250.35.250', country: 'Japon' },
  { name: 'Deutsche Telekom', addr: '194.25.0.60', country: 'Allemagne' },
  { name: 'Verisign', addr: '64.6.64.6', country: 'Anycast' },
]

const OLD_ANSWERS: Record<string, string> = {
  A: '198.51.100.7',
  AAAA: '2001:db8::7',
  CNAME: 'old.example.net.',
  MX: '10 mx-old.example.net.',
  TXT: '"v=spf1 include:old.example.net -all"',
  NS: 'ns1.old-dns.example.',
}
const NEW_ANSWERS: Record<string, string> = {
  A: '203.0.113.10',
  AAAA: '2001:db8::10',
  CNAME: 'new.example.net.',
  MX: '10 mx.example.net.',
  TXT: '"v=spf1 include:new.example.net -all"',
  NS: 'ns1.new-dns.example.',
}

const norm = (s: string) => s.trim().toLowerCase().replace(/\.$/, '')
const rand = (min: number, max: number) => min + Math.random() * (max - min)
const round1 = (n: number) => Math.round(n * 10) / 10
const nowISO = () => new Date().toISOString()
const delay = (msec: number) => new Promise((r) => setTimeout(r, msec))

/* --- One-off tools (v0.2.0) -------------------------------------- */

/** Stable small hash, so a given input gives the same shape of report. */
function hash(s: string): number {
  let h = 2166136261
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619)
  return h >>> 0
}
const fqdn = (s: string) => (s.endsWith('.') ? s : `${s}.`)
const pick = <T>(arr: T[], n: number): T => arr[n % arr.length]
const isoDays = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString()
const hexPairs = (n: number) =>
  Array.from({ length: n }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0').toUpperCase()).join(':')

const INSPECT_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'CAA', 'DMARC']

function mockDNSInspect(input: string, resolverAddr: string): DNSReport {
  const domain = input.trim().toLowerCase().replace(/\.$/, '')
  const h = hash(domain)
  const alias = domain.startsWith('www.')
  const apex = alias ? domain.slice(4) : domain
  const nx = /inexistant|nxdomain/.test(domain)
  const v6 = h % 3 !== 0
  // Now and then a type times out, never A.
  const failing = Math.random() < 0.35 ? pick(INSPECT_TYPES.slice(1), Math.floor(Math.random() * 8)) : ''
  const oct = 10 + (h % 200)
  const ttl = pick([300, 600, 3600, 86400], h)
  const rec = (type: string, name: string, value: string, recTtl = ttl, priority = 0): DNSRecord => ({
    type,
    name: fqdn(name),
    ttl: recTtl,
    value,
    priority,
  })
  const answered = alias ? apex : domain
  const records: Record<string, DNSRecord[]> = {
    A: [rec('A', answered, `203.0.113.${oct}`), rec('A', answered, `203.0.113.${oct + 1}`)],
    AAAA: v6 ? [rec('AAAA', answered, `2001:db8:${(h % 0xfff).toString(16)}::${oct}`), rec('AAAA', answered, `2001:db8:${(h % 0xfff).toString(16)}::${oct + 1}`)] : [],
    CNAME: alias ? [rec('CNAME', domain, fqdn(apex), 3600)] : [],
    MX: [
      rec('MX', answered, `mx1.${fqdn(apex)}`, 3600, 10),
      rec('MX', answered, `mx2.${fqdn(apex)}`, 3600, 20),
      rec('MX', answered, `backup.mail-relay.example.net.`, 3600, 50),
    ],
    NS: alias
      ? []
      : [rec('NS', domain, 'ns1.dns-host.example.', 86400), rec('NS', domain, 'ns2.dns-host.example.', 86400), rec('NS', domain, 'ns3.dns-host.example.', 86400)],
    TXT: [
      rec('TXT', answered, '"v=spf1 include:_spf.google.com include:mailgun.org ~all"'),
      rec('TXT', answered, `"google-site-verification=${h.toString(36)}Xk2pQ9vL0aZ"`),
      rec('TXT', answered, `"MS=ms${(h % 90000000) + 10000000}"`),
      rec('TXT', answered, '"apple-domain-verification=Qm7tYb2LrW9xN4cE"'),
    ],
    SOA: alias
      ? []
      : [rec('SOA', domain, `ns1.dns-host.example. hostmaster.${fqdn(apex)} 2026121001 7200 3600 1209600 300`, 3600)],
    CAA: h % 4 === 0 ? [] : [rec('CAA', answered, '0 issue "letsencrypt.org"'), rec('CAA', answered, `0 iodef "mailto:security@${apex}"`)],
    DMARC: alias ? [] : [rec('TXT', `_dmarc.${domain}`, `"v=DMARC1; p=quarantine; rua=mailto:dmarc@${apex}; pct=100"`)],
  }
  const results: DNSTypeResult[] = INSPECT_TYPES.map((type) => {
    const name = fqdn(type === 'DMARC' ? `_dmarc.${domain}` : domain)
    const rttMs = round1(rand(6, 45))
    if (nx) return { type, name, records: [], rttMs, error: '', status: 'nxdomain' }
    if (type === failing) return { type, name, records: [], rttMs: 3000, error: 'délai dépassé (3 s)', status: 'error' }
    let list = records[type]
    // An alias answers with the CNAME first, then the target's records.
    if (alias && list.length && type !== 'CNAME') list = [...records.CNAME, ...list]
    return { type, name, records: list, rttMs, error: '', status: list.length ? 'ok' : 'nodata' }
  })
  const ptr: Record<string, string> = {}
  for (const r of results) {
    for (const x of r.records) {
      // One address deliberately has no PTR.
      if ((x.type === 'A' || x.type === 'AAAA') && !x.value.endsWith(`${oct + 1}`)) {
        ptr[x.value] = `edge-${x.value.replace(/[.:]+/g, '-')}.par1.cdn.example.net.`
      }
    }
  }
  return {
    at: nowISO(),
    domain: input.trim(),
    resolverAddr: resolverAddr || '1.1.1.1',
    results,
    ptr,
    dnssec: !nx && h % 2 === 0,
    totalMs: round1(Math.max(...results.map((r) => r.rttMs)) + rand(2, 12)),
  }
}

const KNOWN_ASN: Record<number, { name: string; country: string; rir: string; org: string }> = {
  13335: { name: 'CLOUDFLARENET', country: 'US', rir: 'arin', org: 'Cloudflare, Inc.' },
  15169: { name: 'GOOGLE', country: 'US', rir: 'arin', org: 'Google LLC' },
  3215: { name: 'France Telecom - Orange', country: 'FR', rir: 'ripe', org: 'Orange S.A.' },
  16276: { name: 'OVH', country: 'FR', rir: 'ripe', org: 'OVH SAS' },
}
const NO_RDAP_TLDS = ['es', 'vn', 'ch-test']

function mockWhois(input: string): WhoisReport {
  const query = input.trim()
  const at = nowISO()
  const base = { at, query, domain: null, ip: null, asn: null, warning: '' }
  const kind = detectTargetKind(query)
  if (kind === 'asn') {
    const n = parseASN(query)!
    const k = KNOWN_ASN[n] ?? { name: `EXAMPLE-AS${n}`, country: 'DE', rir: 'ripe', org: `Example Networks ${n} GmbH` }
    const asn = { number: n, ...k }
    const server = `https://rdap.${k.rir === 'arin' ? 'arin.net/registry' : 'db.ripe.net'}`
    const raw = JSON.stringify(
      { objectClassName: 'autnum', handle: `AS${n}`, startAutnum: n, endAutnum: n, name: k.name, country: k.country,
        entities: [{ roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', k.org]]] }] },
      null,
      2,
    )
    return { ...base, kind: 'asn', source: 'rdap', server: `${server}/autnum/${n}`, asn, raw }
  }
  const v4 = !query.includes(':')
  if (kind === 'ip') {
    const known = query === '1.1.1.1' || query === '1.0.0.1'
    const parts = query.split('.')
    const ip = v4
      ? {
          start: `${parts.slice(0, 3).join('.')}.0`,
          end: `${parts.slice(0, 3).join('.')}.255`,
          cidr: `${parts.slice(0, 3).join('.')}.0/24`,
          name: known ? 'APNIC-LABS' : 'EXAMPLE-NET-FR',
          handle: known ? '1.1.1.0 - 1.1.1.255' : `NET-${parts[0]}-${parts[1]}`,
          country: known ? 'AU' : 'FR',
          org: known ? 'APNIC and Cloudflare DNS Resolver project' : 'Example Hébergement SAS',
          rir: known ? 'apnic' : Number(parts[0]) < 100 ? 'arin' : 'ripe',
          abuse: known ? 'helpdesk@apnic.net' : 'abuse@example-hebergement.fr',
          asn: known ? 13335 : 16276,
          asnName: known ? 'CLOUDFLARENET' : 'OVH',
        }
      : {
          start: '2001:db8::',
          end: '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff',
          cidr: '',
          name: 'EXAMPLE-V6',
          handle: '2001:db8::/32',
          country: 'NL',
          org: 'Example IPv6 Network B.V.',
          rir: 'ripe',
          abuse: 'abuse@example-v6.nl',
          asn: 0,
          asnName: '',
        }
    const raw = JSON.stringify(
      { objectClassName: 'ip network', handle: ip.handle, startAddress: ip.start, endAddress: ip.end, name: ip.name,
        country: ip.country, cidr0_cidrs: ip.cidr ? [{ v4prefix: ip.start, length: 24 }] : [],
        entities: [
          { roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', ip.org]]] },
          { roles: ['abuse'], vcardArray: ['vcard', [['email', {}, 'text', ip.abuse]]] },
        ] },
      null,
      2,
    )
    return { ...base, kind: 'ip', source: 'rdap', server: `https://rdap.db.${ip.rir}.net/ip/${query}`, ip, raw }
  }
  if (/\s/.test(query) || !query.includes('.')) throw 'requête invalide : domaine, adresse IP ou ASN attendu'

  const name = query.toLowerCase()
  const tld = name.split('.').pop() ?? ''
  const h = hash(name)
  const expired = /expire/.test(name)
  const expiresIn = expired ? -(5 + (h % 40)) : 20 + (h % 700)
  const createdAgo = 400 + (h % 7000)
  const registrar = pick(['OVH SAS', 'Gandi SAS', 'MarkMonitor Inc.', 'Namecheap, Inc.', 'GoDaddy.com, LLC'], h)

  if (NO_RDAP_TLDS.includes(tld)) {
    const created = isoDays(-createdAgo).slice(0, 10)
    const raw = [
      `Domain Name: ${name.toUpperCase()}`,
      `Registrar: ${registrar}`,
      `Creation Date: ${created}`,
      'Registry Expiry Date: (non communiqué)',
      'Name Server: ns1.dns-host.example',
      'Name Server: ns2.dns-host.example',
      'Domain Status: ok',
      '',
      '>>> Last update of WHOIS database <<<',
    ].join('\n')
    return {
      ...base,
      kind: 'domain',
      source: 'whois',
      server: `whois.nic.${tld}`,
      domain: {
        name, handle: '', status: ['ok'], registrar, registrarUrl: '', created: `${created}T00:00:00Z`, updated: '',
        expires: '', nameservers: ['ns1.dns-host.example', 'ns2.dns-host.example'], dnssec: false, registrant: '',
      },
      raw,
      warning: 'champs non reconnus, voir le texte brut',
    }
  }

  // Thin registries (.com, .net): dates come from the registrar's RDAP, followed once.
  const thin = tld === 'com' || tld === 'net'
  const lostRegistrar = /thin/.test(name)
  const domain = {
    name,
    handle: thin ? `${(h % 9_000_000) + 1_000_000}_DOMAIN_${tld.toUpperCase()}-VRSN` : '',
    status: expired
      ? ['redemption period', 'pending delete']
      : pick([['client transfer prohibited', 'client delete prohibited', 'client update prohibited'], ['active'], ['client transfer prohibited']], h),
    registrar,
    registrarUrl: pick(['https://www.ovhcloud.com', 'https://www.gandi.net', 'https://www.markmonitor.com', 'https://www.namecheap.com', 'https://www.godaddy.com'], h),
    created: isoDays(-createdAgo),
    updated: isoDays(-(h % 300)),
    expires: lostRegistrar ? '' : isoDays(expiresIn),
    nameservers: ['ns1.dns-host.example', 'ns2.dns-host.example', ...(h % 2 ? ['ns3.dns-host.example'] : [])],
    dnssec: h % 3 === 0,
    registrant: tld === 'fr' && h % 2 === 0 ? 'Association Exemple' : '',
  }
  const events = [
    { eventAction: 'registration', eventDate: domain.created },
    { eventAction: 'last changed', eventDate: domain.updated },
    ...(domain.expires ? [{ eventAction: 'expiration', eventDate: domain.expires }] : []),
  ]
  const raw = JSON.stringify(
    { objectClassName: 'domain', handle: domain.handle, ldhName: name.toUpperCase(), status: domain.status, events,
      secureDNS: { delegationSigned: domain.dnssec },
      nameservers: domain.nameservers.map((n) => ({ objectClassName: 'nameserver', ldhName: n.toUpperCase() })),
      entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', registrar]]] }],
      links: thin ? [{ rel: 'related', type: 'application/rdap+json', href: `${domain.registrarUrl}/rdap/domain/${name}` }] : [] },
    null,
    2,
  )
  return {
    ...base,
    kind: 'domain',
    source: 'rdap',
    server: thin ? (lostRegistrar ? 'https://rdap.verisign.com/com/v1' : `${domain.registrarUrl}/rdap`) : `https://rdap.nic.${tld}`,
    domain,
    raw,
    warning: lostRegistrar ? 'registrar injoignable : date d’expiration absente du registre' : '',
  }
}

function mockCert(p: Partial<TLSCert> & { subject: string; issuer: string; notBefore: string; notAfter: string }): TLSCert {
  return {
    subjectOrg: '',
    issuerOrg: '',
    serial: hexPairs(16),
    daysLeft: Math.floor((new Date(p.notAfter).getTime() - Date.now()) / 86_400_000),
    sans: [],
    sigAlg: 'SHA256-RSA',
    keyAlg: 'RSA',
    keyBits: 2048,
    sha256: hexPairs(32),
    isCA: false,
    ...p,
  }
}

function mockTLS(input: string, port: number, serverName: string): TLSReport {
  const host = input.trim().toLowerCase()
  const sni = serverName.trim() || host
  const h = hash(host)
  const expired = /expired/.test(host)
  const selfSigned = /self/.test(host)
  const soon = /soon/.test(host)
  const wrongName = /wrong/.test(host)
  const p = port || 443
  const left = expired ? -(3 + (h % 20)) : soon ? 4 + (h % 20) : 45 + (h % 45)
  const notAfter = isoDays(left)
  const notBefore = isoDays(left - 90)
  const apex = sni.replace(/^www\./, '')
  const sans = wrongName ? ['autre-site.example', 'www.autre-site.example'] : [apex, `*.${apex}`, `www.${apex}`, `api.${apex}`]

  let chain: TLSCert[]
  if (selfSigned) {
    chain = [
      mockCert({ subject: sni, subjectOrg: 'Serveur interne', issuer: sni, issuerOrg: 'Serveur interne', notBefore, notAfter,
        sans: [sni, 'localhost'], keyAlg: 'RSA', keyBits: 4096, isCA: true }),
    ]
  } else {
    chain = [
      mockCert({ subject: wrongName ? 'autre-site.example' : apex, issuer: 'R11', issuerOrg: 'Let’s Encrypt', notBefore, notAfter, sans,
        keyAlg: 'ECDSA', keyBits: 256, sigAlg: 'SHA256-RSA' }),
      mockCert({ subject: 'R11', subjectOrg: 'Let’s Encrypt', issuer: 'ISRG Root X1', issuerOrg: 'Internet Security Research Group',
        notBefore: '2024-03-13T00:00:00Z', notAfter: '2027-03-12T23:59:59Z', isCA: true }),
      mockCert({ subject: 'ISRG Root X1', subjectOrg: 'Internet Security Research Group', issuer: 'ISRG Root X1',
        issuerOrg: 'Internet Security Research Group', notBefore: '2015-06-04T11:04:38Z', notAfter: '2035-06-04T11:04:38Z',
        keyBits: 4096, isCA: true }),
    ]
  }
  const verifyError = selfSigned
    ? 'certificat signé par une autorité inconnue'
    : expired
      ? 'certificat expiré ou pas encore valide'
      : wrongName
        ? `le certificat ne correspond pas au nom ${sni}`
        : ''
  return {
    at: nowISO(),
    host,
    port: p,
    serverName: sni,
    ip: /^\d+\.\d+\.\d+\.\d+$/.test(host) ? host : `203.0.113.${10 + (h % 200)}`,
    protocol: h % 5 === 0 ? 'TLS 1.2' : 'TLS 1.3',
    cipher: h % 5 === 0 ? 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256' : pick(['TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256'], h),
    alpn: p === 443 ? (h % 4 === 0 ? 'http/1.1' : 'h2') : '',
    ocspStapled: h % 2 === 0,
    chain,
    valid: !verifyError,
    verifyError,
    hostnameMatch: !wrongName,
    selfSigned,
    expired,
    daysLeft: left,
    handshakeMs: round1(rand(18, 140)),
  }
}

/* --- Active tools (v0.3.0) --------------------------------------- */

/** Generic browser User-Agent (recent Chrome), as sent by `browserUA`; also used for the curl equivalent. */
export const BROWSER_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'

const STATUS_TEXT: Record<number, string> = {
  200: 'OK',
  301: 'Moved Permanently',
  302: 'Found',
  307: 'Temporary Redirect',
  308: 'Permanent Redirect',
  405: 'Method Not Allowed',
}

function mockSecurity(h: number, https: boolean): SecurityHeaders {
  const sec: SecurityHeaders = {
    hsts: https && h % 4 !== 0 ? 'max-age=31536000; includeSubDomains' : '',
    csp: h % 3 === 0 ? "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'" : h % 3 === 1 ? "default-src 'self' (report-only)" : '',
    xFrameOptions: h % 5 !== 0 ? 'SAMEORIGIN' : '',
    xContentTypeOptions: 'nosniff',
    referrerPolicy: h % 2 === 0 ? 'strict-origin-when-cross-origin' : '',
    permissionsPolicy: h % 7 === 0 ? 'camera=(), microphone=(), geolocation=()' : '',
    score: 0,
  }
  sec.score = [sec.hsts, sec.csp, sec.xFrameOptions, sec.xContentTypeOptions, sec.referrerPolicy, sec.permissionsPolicy].filter(
    Boolean,
  ).length
  return sec
}

function mockHTTP(rawURL: string, opts: HTTPOptions): HTTPReport {
  let input = rawURL.trim()
  if (!input) throw 'URL vide'
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(input)) input = `https://${input}`
  let start: URL
  try {
    start = new URL(input)
  } catch {
    throw `URL invalide : ${rawURL.trim()}`
  }
  if (start.protocol !== 'http:' && start.protocol !== 'https:') throw `schéma non pris en charge : ${start.protocol.replace(':', '')}`
  const host = start.hostname
  const h = hash(host)
  const max = Math.min(20, Math.max(1, opts.maxRedirects || 10))
  const report: HTTPReport = {
    at: nowISO(),
    url: start.href,
    finalUrl: '',
    hops: [],
    totalMs: 0,
    redirectLoop: false,
    tooManyRedirects: false,
    security: { hsts: '', csp: '', xFrameOptions: '', xContentTypeOptions: '', referrerPolicy: '', permissionsPolicy: '', score: 0 },
    error: '',
  }
  if (/down/.test(host)) {
    report.error = `connexion impossible à ${host} : délai dépassé (10 s)`
    report.totalMs = 10_000
    return report
  }

  /** Next URL in the simulated chain, or '' for the final 200. */
  const nextOf = (u: URL, i: number): string => {
    if (/loop/.test(host)) return u.hostname.startsWith('www.') ? `https://${host}/` : `https://www.${host}/`
    if (/many/.test(host)) return `https://${host}/etape/${i + 1}`
    if (u.protocol === 'http:') return `https://${u.host}${u.pathname}${u.search}`
    if (!u.hostname.startsWith('www.') && h % 3 !== 0) return `https://www.${u.host}${u.pathname}${u.search}`
    return ''
  }

  const seen = new Set<string>()
  let cur = start
  for (let i = 0; ; i++) {
    seen.add(cur.href)
    const next = nextOf(cur, i)
    const https = cur.protocol === 'https:'
    const ip = /^\d+\.\d+\.\d+\.\d+$/.test(cur.hostname) ? cur.hostname : `203.0.113.${10 + (hash(cur.hostname) % 200)}`
    const rttMs = round1(rand(25, 160))
    const server = pick(['nginx', 'cloudflare', 'Apache', 'envoy'], h)
    const headers: Record<string, string> = {
      date: new Date().toUTCString(),
      server,
    }
    let status: number
    let contentType = ''
    let title = ''
    let contentLength = 0
    if (next) {
      status = /loop/.test(host) ? 302 : cur.protocol === 'http:' ? 301 : /many/.test(host) ? 307 : 308
      headers.location = next
      headers['content-type'] = 'text/html; charset=utf-8'
      headers['content-length'] = '162'
      contentType = headers['content-type']
      contentLength = 162
    } else if (opts.method === 'HEAD' && /nohead/.test(host)) {
      status = 405
      headers.allow = 'GET, POST'
      headers['content-length'] = '0'
    } else {
      status = 200
      contentType = 'text/html; charset=utf-8'
      contentLength = 18_000 + (h % 40_000)
      headers['content-type'] = contentType
      headers['content-length'] = String(contentLength)
      headers['cache-control'] = 'max-age=600'
      headers.vary = 'Accept-Encoding'
      headers.etag = `"${(h % 0xffffff).toString(16)}-${(h % 977).toString(16)}"`
      if (opts.method === 'GET') {
        const site = host.replace(/^www\./, '')
        title = opts.browserUA ? `${site} · Accueil` : `${site} · Accueil (version légère)`
      }
    }
    const final = !next
    const sec = final ? mockSecurity(h, https) : null
    if (sec) {
      if (sec.hsts) headers['strict-transport-security'] = sec.hsts
      if (sec.csp.endsWith(' (report-only)')) headers['content-security-policy-report-only'] = sec.csp.replace(' (report-only)', '')
      else if (sec.csp) headers['content-security-policy'] = sec.csp
      if (sec.xFrameOptions) headers['x-frame-options'] = sec.xFrameOptions
      if (sec.xContentTypeOptions) headers['x-content-type-options'] = sec.xContentTypeOptions
      if (sec.referrerPolicy) headers['referrer-policy'] = sec.referrerPolicy
      if (sec.permissionsPolicy) headers['permissions-policy'] = sec.permissionsPolicy
    }
    const hop: HTTPHop = {
      url: cur.href,
      ip,
      status,
      statusText: STATUS_TEXT[status] ?? '',
      protocol: https && h % 4 !== 1 ? 'HTTP/2.0' : 'HTTP/1.1',
      tls: https,
      location: next,
      redirect: !!next,
      rttMs,
      headers,
      server,
      contentType,
      contentLength,
      title,
    }
    report.hops.push(hop)
    report.totalMs += rttMs
    report.finalUrl = cur.href
    if (!next) break
    if (!opts.followRedirects) break
    const target = new URL(next, cur)
    if (seen.has(target.href)) {
      report.redirectLoop = true
      break
    }
    if (i + 1 > max) {
      report.tooManyRedirects = true
      break
    }
    cur = target
  }
  // Security headers are read on the last hop only.
  const hd = report.hops[report.hops.length - 1].headers
  const csp = hd['content-security-policy'] ?? (hd['content-security-policy-report-only'] ? `${hd['content-security-policy-report-only']} (report-only)` : '')
  const sec: SecurityHeaders = {
    hsts: hd['strict-transport-security'] ?? '',
    csp,
    xFrameOptions: hd['x-frame-options'] ?? '',
    xContentTypeOptions: hd['x-content-type-options'] ?? '',
    referrerPolicy: hd['referrer-policy'] ?? '',
    permissionsPolicy: hd['permissions-policy'] ?? '',
    score: 0,
  }
  sec.score = [sec.hsts, sec.csp, sec.xFrameOptions, sec.xContentTypeOptions, sec.referrerPolicy, sec.permissionsPolicy].filter(Boolean).length
  report.security = sec
  report.totalMs = round1(report.totalMs)
  return report
}

/* CIDR math, IPv4 and IPv6, on bigint. */

type ParsedIP = { version: 4 | 6; value: bigint; bits: number }

function parseIPv4(s: string): bigint | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s)
  if (!m) return null
  let v = 0n
  for (const part of m.slice(1)) {
    if (part.length > 1 && part.startsWith('0')) return null
    const n = Number(part)
    if (n > 255) return null
    v = (v << 8n) | BigInt(n)
  }
  return v
}

function parseIPv6(s: string): bigint | null {
  if (!/^[0-9a-f:.]+$/i.test(s) || !s.includes(':')) return null
  let str = s
  // Embedded IPv4 tail (::ffff:192.0.2.1).
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(str)
  if (v4) {
    const n = parseIPv4(v4[1])
    if (n === null) return null
    str = str.slice(0, -v4[1].length) + `${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`
  }
  const halves = str.split('::')
  if (halves.length > 2) return null
  const head = halves[0] ? halves[0].split(':') : []
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const missing = 8 - head.length - tail.length
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail]
  let v = 0n
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null
    v = (v << 16n) | BigInt(parseInt(g, 16))
  }
  return v
}

function parseIP(s: string): ParsedIP | null {
  const v4 = parseIPv4(s)
  if (v4 !== null) return { version: 4, value: v4, bits: 32 }
  const v6 = parseIPv6(s)
  if (v6 !== null) return { version: 6, value: v6, bits: 128 }
  return null
}

function formatIPv4(v: bigint): string {
  return [24n, 16n, 8n, 0n].map((sh) => String((v >> sh) & 255n)).join('.')
}

/** RFC 5952 text form: lower case, longest run of zero groups compressed. */
function formatIPv6(v: bigint): string {
  const groups = Array.from({ length: 8 }, (_, i) => Number((v >> BigInt(112 - i * 16)) & 0xffffn))
  let best = -1
  let bestLen = 1
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++
      continue
    }
    let j = i
    while (j < 8 && groups[j] === 0) j++
    if (j - i > bestLen) {
      best = i
      bestLen = j - i
    }
    i = j
  }
  const hex = groups.map((g) => g.toString(16))
  if (best < 0) return hex.join(':')
  return `${hex.slice(0, best).join(':')}::${hex.slice(best + bestLen).join(':')}`
}

const formatIP = (version: 4 | 6, v: bigint) => (version === 4 ? formatIPv4(v) : formatIPv6(v))
const maskOf = (bits: number, prefix: number) => ((1n << BigInt(bits)) - 1n) ^ ((1n << BigInt(bits - prefix)) - 1n)

type Range = { net: string; prefix: number; scope: string }
const SCOPES_V4: Range[] = [
  { net: '127.0.0.0', prefix: 8, scope: 'bouclage' },
  { net: '10.0.0.0', prefix: 8, scope: 'privé' },
  { net: '172.16.0.0', prefix: 12, scope: 'privé' },
  { net: '192.168.0.0', prefix: 16, scope: 'privé' },
  { net: '100.64.0.0', prefix: 10, scope: 'partagé' },
  { net: '169.254.0.0', prefix: 16, scope: 'lien local' },
  { net: '224.0.0.0', prefix: 4, scope: 'multicast' },
  { net: '192.0.2.0', prefix: 24, scope: 'documentation' },
  { net: '198.51.100.0', prefix: 24, scope: 'documentation' },
  { net: '203.0.113.0', prefix: 24, scope: 'documentation' },
  { net: '0.0.0.0', prefix: 8, scope: 'réservé' },
  { net: '240.0.0.0', prefix: 4, scope: 'réservé' },
]
const SCOPES_V6: Range[] = [
  { net: '::1', prefix: 128, scope: 'bouclage' },
  { net: '::', prefix: 128, scope: 'réservé' },
  { net: '2001:db8::', prefix: 32, scope: 'documentation' },
  { net: 'fe80::', prefix: 10, scope: 'lien local' },
  { net: 'fc00::', prefix: 7, scope: 'privé' },
  { net: 'ff00::', prefix: 8, scope: 'multicast' },
  { net: '2000::', prefix: 3, scope: 'public' },
]

function scopeOf(ip: ParsedIP): string {
  const table = ip.version === 4 ? SCOPES_V4 : SCOPES_V6
  for (const r of table) {
    const net = parseIP(r.net)!.value
    const mask = maskOf(ip.bits, r.prefix)
    if ((ip.value & mask) === net) return r.scope
  }
  return ip.version === 4 ? 'public' : 'réservé'
}

function classOf(v: bigint): string {
  const first = Number(v >> 24n)
  if (first < 128) return 'A'
  if (first < 192) return 'B'
  if (first < 224) return 'C'
  if (first < 240) return 'D'
  return 'E'
}

/** Parses "a.b.c.d/n", "a.b.c.d m.m.m.m", a bare IP or "v6/n". */
function parseCIDR(input: string): { ip: ParsedIP; prefix: number } {
  const s = input.trim()
  if (!s) throw 'entrée vide'
  const m = /^([^\s/]+)(?:\s*\/\s*(\d{1,3})|\s+(\d+\.\d+\.\d+\.\d+))?$/.exec(s)
  if (!m) throw `format non reconnu : ${s} (exemples : 10.0.0.0/8, 192.168.1.10 255.255.255.0, 2001:db8::/32)`
  const ip = parseIP(m[1])
  if (!ip) throw `adresse IP invalide : ${m[1]}`
  let prefix = ip.bits
  if (m[2] !== undefined) {
    prefix = Number(m[2])
    if (prefix > ip.bits) throw `préfixe invalide : /${m[2]} (0 à ${ip.bits} en IPv${ip.version})`
  } else if (m[3] !== undefined) {
    if (ip.version !== 4) throw 'un masque décimal ne s’applique qu’à une adresse IPv4'
    const mask = parseIPv4(m[3])
    if (mask === null) throw `masque invalide : ${m[3]}`
    const bin = mask.toString(2).padStart(32, '0')
    if (!/^1*0*$/.test(bin)) throw `masque non contigu : ${m[3]}`
    prefix = bin.indexOf('0') < 0 ? 32 : bin.indexOf('0')
  }
  return { ip, prefix }
}

function mockCIDRInfo(input: string): CIDRInfo {
  const { ip, prefix } = parseCIDR(input)
  const { version, bits, value } = ip
  const mask = maskOf(bits, prefix)
  const wild = ((1n << BigInt(bits)) - 1n) ^ mask
  const net = value & mask
  const last = net | wild
  const size = 1n << BigInt(bits - prefix)
  let first = net
  let lastHost = last
  let hosts = size
  if (version === 4 && prefix < 31) {
    first = net + 1n
    lastHost = last - 1n
    hosts = size - 2n
  }
  const fmt = (v: bigint) => formatIP(version, v)
  return {
    input: input.trim(),
    cidr: `${fmt(net)}/${prefix}`,
    version,
    prefix,
    address: fmt(value),
    network: fmt(net),
    broadcast: version === 4 ? fmt(last) : '',
    firstHost: fmt(first),
    lastHost: fmt(lastHost),
    hosts: hosts.toString(),
    netmask: fmt(mask),
    wildcard: fmt(wild),
    netmaskBinary:
      version === 4
        ? mask
            .toString(2)
            .padStart(32, '0')
            .replace(/(.{8})(?!$)/g, '$1.')
        : '',
    class: version === 4 ? classOf(value) : '',
    scope: scopeOf(ip),
  }
}

function mockCIDRSplit(cidr: string, newPrefix: number): string[] {
  const { ip, prefix } = parseCIDR(cidr)
  if (!Number.isInteger(newPrefix) || newPrefix <= prefix || newPrefix > ip.bits) {
    throw `le nouveau préfixe doit être compris entre /${prefix + 1} et /${ip.bits}`
  }
  const count = 1n << BigInt(newPrefix - prefix)
  if (count > 1024n) throw `trop de sous-réseaux : ${count.toString()} (1024 au plus)`
  const net = ip.value & maskOf(ip.bits, prefix)
  const step = 1n << BigInt(ip.bits - newPrefix)
  const out: string[] = []
  for (let i = 0n; i < count; i++) out.push(`${formatIP(ip.version, net + i * step)}/${newPrefix}`)
  return out
}

/* Port scan */

const COMMON_PORTS = [
  21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017,
]

const MOCK_SERVICES: Record<number, string> = {
  20: 'ftp-data', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'domain', 67: 'dhcp', 69: 'tftp', 80: 'http',
  88: 'kerberos', 110: 'pop3', 111: 'sunrpc', 119: 'nntp', 123: 'ntp', 135: 'msrpc', 137: 'netbios-ns', 139: 'netbios-ssn',
  143: 'imap', 161: 'snmp', 389: 'ldap', 443: 'https', 445: 'microsoft-ds', 465: 'smtps', 514: 'syslog', 587: 'submission',
  631: 'ipp', 636: 'ldaps', 873: 'rsync', 993: 'imaps', 995: 'pop3s', 1080: 'socks', 1194: 'openvpn', 1433: 'ms-sql-s',
  1521: 'oracle', 1723: 'pptp', 1883: 'mqtt', 2049: 'nfs', 3000: 'ppp', 3306: 'mysql', 3389: 'ms-wbt-server',
  5060: 'sip', 5432: 'postgresql', 5672: 'amqp', 5900: 'vnc', 6379: 'redis', 8000: 'http-alt', 8080: 'http-proxy',
  8443: 'https-alt', 9000: 'cslistener', 9200: 'elasticsearch', 11211: 'memcache', 27017: 'mongodb',
}

/** "22,80,443,8000-8100" or "courants" → sorted unique ports. */
function parsePortSpec(spec: string): number[] {
  const s = spec.trim().toLowerCase()
  if (!s) throw 'aucun port indiqué'
  if (s === 'courants') return [...COMMON_PORTS]
  const set = new Set<number>()
  for (const raw of s.split(',')) {
    const item = raw.trim()
    if (!item) continue
    const m = /^(\d+)(?:\s*-\s*(\d+))?$/.exec(item)
    if (!m) throw `élément de ports invalide : « ${item} »`
    const a = Number(m[1])
    const b = m[2] !== undefined ? Number(m[2]) : a
    if (a < 1 || b > 65535 || a > 65535) throw `port hors limites : « ${item} » (1 à 65535)`
    if (a > b) throw `plage inversée : « ${item} »`
    if (b - a >= 1024 || set.size + (b - a + 1) > 4096) throw 'trop de ports : 1024 au plus par test'
    for (let p = a; p <= b; p++) set.add(p)
  }
  if (!set.size) throw 'aucun port indiqué'
  if (set.size > 1024) throw `trop de ports : ${set.size} (1024 au plus par test)`
  return [...set].sort((x, y) => x - y)
}

const MOCK_OPEN = new Set([22, 80, 443, 8080])
const MOCK_FILTERED = new Set([135, 139, 445, 3389, 1433])

/* OSINT map */

const OSINT_SUBS = [
  'www', 'api', 'app', 'mail', 'webmail', 'blog', 'shop', 'cdn', 'static', 'img', 'dev', 'staging', 'test',
  'vpn', 'remote', 'intranet', 'git', 'ci', 'status', 'docs', 'support', 'auth', 'm', 'old', 'legacy',
]

type MockASN = { id: string; name: string; country: string; rir: string; prefix: string }
const OSINT_ASNS: MockASN[] = [
  { id: 'AS13335', name: 'CLOUDFLARENET', country: 'US', rir: 'ARIN', prefix: '104.16.0.0/13' },
  { id: 'AS16509', name: 'AMAZON-02', country: 'US', rir: 'ARIN', prefix: '52.84.0.0/15' },
  { id: 'AS16276', name: 'OVH', country: 'FR', rir: 'RIPE NCC', prefix: '51.68.0.0/16' },
]

/**
 * Simulated passive collection: progress over ~3 s through sources → resolve → enrich → pivot → done.
 * Same input, same graph; `ctl.cancelled` returns the partial graph.
 */
async function mockOSINT(
  runId: string,
  input: string,
  opts: OSINTOptions,
  otxKey: string,
  ctl: { cancelled: boolean },
  emit: (e: OsintProgressEvent) => void,
): Promise<OSINTGraph> {
  const kind = detectTargetKind(input)
  const target = normalizeTarget(input)
  const domain = kind === 'domain' ? target : ''
  const started = Date.now()
  const h = hash(target)
  const enabled = new Set(opts.sources)
  const maxHosts = opts.maxHosts > 0 ? opts.maxHosts : 200
  const nodes = new Map<string, OSINTNode>()
  const edges = new Map<string, OSINTEdge>()
  const limits: string[] = []

  const addNode = (id: string, kind: OSINTNode['kind'], src: string, data: Record<string, string> = {}) => {
    let n = nodes.get(id)
    if (!n) nodes.set(id, (n = { id, kind, label: id, flagged: false, sources: [], data: {} }))
    if (src && !n.sources.includes(src)) n.sources.push(src)
    Object.assign(n.data, data)
    return n
  }
  const addEdge = (from: string, to: string, kind: OSINTEdge['kind']) => edges.set(`${from}|${to}|${kind}`, { from, to, kind })
  const progress = (stage: OsintProgressEvent['stage'], done: number, total: number, message: string) =>
    emit({ runId, stage, done, total, message })

  // Sources without object for the starting point are skipped, like the backend.
  const applicable: Record<string, boolean> = {
    crtsh: kind === 'domain' || (kind === 'ip' && opts.depth === 2),
    otx: kind !== 'asn',
    hackertarget: kind !== 'asn',
    internetdb: kind !== 'asn',
    ripestat: kind !== 'domain',
  }
  const sources: OSINTSource[] = (['crtsh', 'otx', 'hackertarget', 'internetdb', 'ripestat'] as const).map((name) => ({
    name,
    status: enabled.has(name) && applicable[name] ? 'ok' : 'skipped',
    count: 0,
    ms: 0,
    error: '',
  }))
  const source = (name: string) => sources.find((x) => x.name === name)!
  // Without an API key the mock answers like OTX does now: 403, reported as a source error.
  const otx = source('otx')
  if (otx.status === 'ok' && !otxKey) {
    otx.status = 'error'
    otx.error = 'OTX : clé API requise (Réglages)'
  }
  const sourceOK = (name: string) => source(name).status === 'ok'

  const finish = (): OSINTGraph => ({
    runId,
    at: nowISO(),
    target,
    kind,
    domain,
    nodes: [...nodes.values()],
    edges: [...edges.values()],
    sources,
    durationMs: Date.now() - started,
    cancelled: ctl.cancelled,
    truncated: limits.length > 0,
    limits: [...limits],
    extensions: [],
  })
  const done = (): OSINTGraph => {
    const graph = finish()
    progress('done', 1, 1, `Collecte terminée : ${num(graph.nodes.length)} nœuds, ${num(graph.edges.length)} relations`)
    return graph
  }
  const ctx: MockOsintCtx = { target, h, opts, enabled, ctl, limits, nodes, edges, addNode, addEdge, progress, source, sourceOK, finish, done }
  if (kind === 'ip') return mockOSINTFromIP(ctx)
  if (kind === 'asn') return mockOSINTFromASN(ctx)

  addNode(domain, 'domain', '')

  // 1. Sources, in parallel in the real backend: one event per source here.
  const discovery = (['crtsh', 'otx', 'hackertarget'] as const).filter((n) => enabled.has(n))
  const otxFailed = otx.status === 'error'
  const names = OSINT_SUBS.map((sub, i) => ({ sub, i, name: `${sub}.${domain}` }))
  const flaggedSub = h % 2 ? 'old' : 'legacy'
  const citedBy = (i: number): string[] => {
    const out: string[] = []
    if ((h >>> i % 7) % 5 !== 0 || i < 6 || i >= 23) out.push('crtsh')
    if ((i + h) % 3 === 0 || i < 3 || OSINT_SUBS[i] === flaggedSub) out.push('otx')
    if ((i + (h >>> 3)) % 4 === 0 || i < 2) out.push('hackertarget')
    if (!out.length) out.push('crtsh')
    return out
  }
  progress('sources', 0, discovery.length, 'Interrogation des sources passives')
  for (const [k, name] of discovery.entries()) {
    const t0 = Date.now()
    await delay(rand(250, 400))
    if (ctl.cancelled) return finish()
    const src = source(name)
    if (name === 'otx' && otxFailed) {
      src.ms = Date.now() - t0
      progress('sources', k + 1, discovery.length, src.error)
      continue
    }
    if (name === 'hackertarget' && domain.includes('quota')) {
      src.status = 'error'
      src.error = 'API count exceeded - Increase Quota with Membership'
      src.ms = Date.now() - t0
      progress('sources', k + 1, discovery.length, `HackerTarget : ${src.error}`)
      continue
    }
    for (const n of names) {
      if (!citedBy(n.i).includes(name)) continue
      const data: Record<string, string> = {}
      if (name === 'crtsh') data.firstSeen = isoDays(-30 - ((h >>> n.i % 11) % 1800))
      if (name === 'otx' && n.sub === flaggedSub) {
        data.pulses = String(2 + (h % 4))
      }
      const node = addNode(n.name, 'subdomain', name, data)
      if (data.pulses) node.flagged = true
      addEdge(domain, n.name, 'sub')
      src.count++
    }
    if (name === 'otx') addNode(domain, 'domain', 'otx')
    if (name === 'crtsh') addNode(domain, 'domain', 'crtsh', { firstSeen: isoDays(-2400 - (h % 900)) })
    src.ms = Date.now() - t0
    const label = { crtsh: 'crt.sh', otx: 'OTX', hackertarget: 'HackerTarget' }[name]
    progress('sources', k + 1, discovery.length, `${label} : ${num(src.count)} noms`)
  }

  // 2. Resolution of the hosts (apex first, then alphabetical), NS and MX of the domain.
  const o = (n: number) => 1 + ((h >>> n) % 250)
  const ips = {
    cf1: `104.21.${o(1)}.${o(2)}`,
    cf2: `172.67.${o(3)}.${o(4)}`,
    ns1: `173.245.58.${o(5)}`,
    ns2: `108.162.192.${o(6)}`,
    aws1: `52.84.${o(7)}.${o(8)}`,
    aws2: `3.160.${o(9)}.${o(10)}`,
    ovh1: `51.68.${o(11)}.${o(12)}`,
    ovh2: `51.77.${o(13)}.${o(14)}`,
  }
  const asnOf: Record<string, MockASN> = {}
  for (const [k, ip] of Object.entries(ips)) asnOf[ip] = OSINT_ASNS[k.startsWith('cf') || k.startsWith('ns') ? 0 : k.startsWith('aws') ? 1 : 2]
  const hostIPs = (sub: string): string[] => {
    if (['intranet', 'test', 'old', 'git', 'ci'].includes(sub)) return []
    if (['mail', 'webmail', 'vpn', 'remote', 'legacy'].includes(sub)) return [sub === 'legacy' ? ips.ovh2 : ips.ovh1]
    if (['cdn', 'static', 'img', 'docs'].includes(sub)) return [ips.aws1, ips.aws2]
    return [ips.cf1, ips.cf2]
  }
  const cnameOf: Record<string, string> = {
    www: domain,
    cdn: `d${(h % 90000) + 10000}.cloudfront.net`,
    static: `cdn.${domain}`,
    status: `stats.uptimerobot.com`,
    docs: `${domain.split('.')[0]}.gitbook.io`,
  }

  if (opts.resolve) {
    const hosts = [domain, ...[...nodes.values()].filter((n) => n.kind === 'subdomain').map((n) => n.id).sort()]
    if (hosts.length > maxHosts) limits.push(`${num(maxHosts)} hôtes résolus sur ${num(hosts.length)}, plafond atteint`)
    const todo = hosts.slice(0, maxHosts)
    const total = todo.length + 3
    const ns = [`${pick(['anna', 'bob', 'carl', 'dina'], h)}.ns.cloudflare.com`, `${pick(['lara', 'mike', 'noah', 'olga'], h >>> 2)}.ns.cloudflare.com`]
    const mx = `mx.${pick(['mail.ovh.net', 'mail.protection.outlook.com', 'aspmx.l.google.com'], h >>> 4)}`
    const all: { id: string; kind: OSINTNode['kind']; ips: string[]; cname?: string }[] = [
      ...todo.map((id) => {
        const sub = id === domain ? '' : id.slice(0, -domain.length - 1)
        return { id, kind: nodes.get(id)!.kind, ips: id === domain ? [ips.cf1, ips.cf2] : hostIPs(sub), cname: cnameOf[sub] }
      }),
      { id: ns[0], kind: 'ns' as const, ips: [ips.ns1] },
      { id: ns[1], kind: 'ns' as const, ips: [ips.ns2] },
      { id: mx, kind: 'mx' as const, ips: [ips.ovh1] },
    ]
    for (let i = 0; i < all.length; i++) {
      const x = all[i]
      const node = addNode(x.id, x.kind, x.kind === 'ns' || x.kind === 'mx' ? 'dns' : '')
      if (x.kind === 'ns') addEdge(domain, x.id, 'ns')
      if (x.kind === 'mx') addEdge(domain, x.id, 'mx')
      if (x.cname) {
        node.data.cname = x.cname
        if (nodes.has(x.cname)) addEdge(x.id, x.cname, 'cname')
      }
      if (x.ips.length) {
        if (!node.sources.includes('dns')) node.sources.push('dns')
        node.data.ips = x.ips.join(', ')
        for (const ip of x.ips) {
          addNode(ip, 'ip', 'dns')
          addEdge(x.id, ip, 'a')
        }
      }
      if (i % 6 === 5 || i === all.length - 1) {
        await delay(90)
        if (ctl.cancelled) return finish()
        progress('resolve', i + 1, total, `Résolution DNS : ${num(i + 1)} / ${num(total)} hôtes`)
      }
    }
  }

  // 3. Enrichment of the IPs: PTR, ASN (Team Cymru), InternetDB, OTX.
  const ipNodes = [...nodes.values()].filter((n) => n.kind === 'ip')
  const flaggedIP = ipNodes.find((n) => n.id === ips.ovh2)
  for (let i = 0; i < ipNodes.length; i++) {
    const n = ipNodes[i]
    await delay(rand(70, 110))
    if (ctl.cancelled) return finish()
    const asn = asnOf[n.id]
    const ptr: Record<string, string> = {
      AS13335: '',
      AS16509: `server-${n.id.replace(/\./g, '-')}.cdg50.r.cloudfront.net`,
      AS16276: `ip${n.id.split('.').slice(2).join('-')}.ip-${n.id.split('.').slice(0, 3).join('-')}.eu`,
    }
    if (ptr[asn.id]) n.data.ptr = ptr[asn.id]
    Object.assign(n.data, { asn: asn.id, asnName: asn.name, prefix: asn.prefix })
    addNode(asn.id, 'asn', '', { name: asn.name, country: asn.country, rir: asn.rir })
    addEdge(n.id, asn.id, 'asn')
    if (enabled.has('internetdb')) {
      source('internetdb').count++
      if (!n.sources.includes('internetdb')) n.sources.push('internetdb')
      if (asn.id === 'AS13335') {
        Object.assign(n.data, { ports: '80, 443, 2052, 2053, 8080, 8443', tags: 'cdn' })
      } else if (asn.id === 'AS16509') {
        Object.assign(n.data, { ports: '80, 443', hostnames: n.data.ptr ?? '', tags: 'cdn, cloud' })
      } else {
        Object.assign(n.data, {
          ports: n === flaggedIP ? '21, 22, 80, 443, 3306' : '25, 110, 143, 443, 587, 993',
          hostnames: n.data.ptr ?? '',
          vulns: n === flaggedIP ? String(3 + (h % 9)) : '0',
        })
      }
    }
    if (sourceOK('otx') && n === flaggedIP) {
      n.data.pulses = String(1 + (h % 3))
      n.flagged = true
      if (!n.sources.includes('otx')) n.sources.push('otx')
    }
    progress('enrich', i + 1, ipNodes.length, `Enrichissement : ${num(i + 1)} / ${num(ipNodes.length)} IP`)
  }
  if (enabled.has('internetdb')) source('internetdb').ms = ipNodes.length * 90

  // 4. Pivot: reverse IP lookup on the most shared address.
  if (opts.depth === 2 && enabled.has('hackertarget') && source('hackertarget').status === 'ok' && ipNodes.length) {
    const shared = [...ipNodes].sort(
      (a, b) =>
        [...edges.values()].filter((e) => e.to === b.id && e.kind === 'a').length -
        [...edges.values()].filter((e) => e.to === a.id && e.kind === 'a').length,
    )
    const total = Math.min(3, shared.length)
    for (let i = 0; i < total; i++) {
      await delay(150)
      if (ctl.cancelled) return finish()
      if (i === 0) {
        const other = `${pick(['atelier', 'maison', 'studio', 'agence'], h)}-${domain.split('.')[0]}.com`
        addNode(other, 'domain', 'hackertarget', { pivot: 'reverse-ip' })
        addEdge(shared[i].id, other, 'hosts')
      }
      progress('pivot', i + 1, total, `IP inverse : ${num(i + 1)} / ${num(total)} adresses`)
    }
  }

  return done()
}

type MockOsintCtx = {
  target: string
  h: number
  opts: OSINTOptions
  enabled: Set<string>
  ctl: { cancelled: boolean }
  limits: string[]
  nodes: Map<string, OSINTNode>
  edges: Map<string, OSINTEdge>
  addNode: (id: string, kind: OSINTNode['kind'], src: string, data?: Record<string, string>) => OSINTNode
  addEdge: (from: string, to: string, kind: OSINTEdge['kind']) => void
  progress: (stage: OsintProgressEvent['stage'], done: number, total: number, message: string) => void
  source: (name: string) => OSINTSource
  sourceOK: (name: string) => boolean
  finish: () => OSINTGraph
  done: () => OSINTGraph
}

const OSINT_WORDS = [
  'atelier', 'boutique', 'cabinet', 'domaine', 'ecole', 'ferme', 'galerie', 'hotel', 'immo', 'jardin', 'kine',
  'librairie', 'maison', 'notaire', 'optique', 'pizzeria', 'quincaillerie', 'restaurant', 'studio', 'traiteur',
  'univers', 'voyages', 'webagence', 'yoga', 'zen', 'auto', 'bio', 'club', 'deco', 'events',
]
const OSINT_PLACES = ['lyon', 'paris', 'nantes', 'lille', 'rennes', 'nice', 'brest', 'tours', 'dijon', 'metz', 'pau', 'caen']
const OSINT_TLDS = ['fr', 'com', 'net', 'eu', 'org', 'bzh', 'paris', 'io']
const OSINT_HT_CAP = 50

/** Mock run from an IP: enrich the address, find hosted domains, resolve them, optional crt.sh pivot. */
async function mockOSINTFromIP(c: MockOsintCtx): Promise<OSINTGraph> {
  const { target: ip, h, opts, ctl, limits, addNode, addEdge, progress, source, sourceOK, finish } = c
  const v4 = !ip.includes(':')
  const maxHosts = opts.maxHosts > 0 ? opts.maxHosts : 200
  const root = addNode(ip, 'ip', '')
  const rootASN = ip.startsWith('1.1.1.') || ip.startsWith('1.0.0.') ? OSINT_ASNS[0] : OSINT_ASNS[2 - (h % 2)]

  // 1. Enrichment of the starting address.
  progress('enrich', 0, 1, `Enrichissement de ${ip}`)
  await delay(rand(250, 400))
  if (ctl.cancelled) return finish()
  if (v4) root.data.ptr = rootASN.id === 'AS16276' ? `ns${(h % 900) + 100}.ip-${ip.split('.').slice(0, 3).join('-')}.eu` : ''
  Object.assign(root.data, { asn: rootASN.id, asnName: rootASN.name, prefix: rootASN.prefix })
  addNode(rootASN.id, 'asn', '', { name: rootASN.name, country: rootASN.country, rir: rootASN.rir })
  addEdge(ip, rootASN.id, 'asn')
  if (sourceOK('ripestat')) {
    const r = source('ripestat')
    r.count = 1
    r.ms = 180 + (h % 120)
    root.sources.push('ripestat')
  }
  if (sourceOK('internetdb')) {
    Object.assign(root.data, { ports: '22, 80, 443, 3306', vulns: String(h % 4), tags: 'self-signed' })
    root.sources.push('internetdb')
  }
  if (sourceOK('otx') && h % 3 === 0) {
    root.data.pulses = String(1 + (h % 4))
    root.flagged = true
    root.sources.push('otx')
  }
  progress('enrich', 1, 1, `Enrichissement de ${ip} terminé`)

  // 2. Hosted domains: HackerTarget reverse IP, InternetDB hostnames, OTX passive DNS.
  const total = ip.includes('203.0.113') ? 70 : 12 + (h % 49)
  const all: string[] = []
  for (let i = 0; all.length < total; i++) {
    const name = `${pick(OSINT_WORDS, i + h)}-${pick(OSINT_PLACES, (i * 7 + (h >>> 3)) % 97)}.${pick(OSINT_TLDS, (i * 3 + (h >>> 5)) % 89)}`
    if (!all.includes(name)) all.push(name)
  }
  const citedBy = new Map<string, string[]>()
  const discovery = (['hackertarget', 'internetdb', 'otx'] as const).filter((n) => sourceOK(n))
  const ordered: string[] = []
  progress('sources', 0, discovery.length, 'Recherche des domaines hébergés')
  for (const [k, name] of discovery.entries()) {
    await delay(rand(250, 400))
    if (ctl.cancelled) return finish()
    const src = source(name)
    let found =
      name === 'hackertarget' ? all.filter((_, i) => i % 5 !== 4) : name === 'internetdb' ? all.filter((_, i) => i % 6 === 0) : all.filter((_, i) => i % 4 === 1 || i % 5 === 4)
    if (name === 'hackertarget' && found.length > OSINT_HT_CAP) {
      found = found.slice(0, OSINT_HT_CAP)
      limits.push(`HackerTarget : ${OSINT_HT_CAP} domaines sur cette IP, liste tronquée`)
    }
    src.count = found.length
    src.ms = 300 + ((h >>> k) % 400)
    for (const d of [...found].sort()) {
      const list = citedBy.get(d) ?? []
      if (!list.length) ordered.push(d)
      list.push(name)
      citedBy.set(d, list)
    }
    progress('sources', k + 1, discovery.length, `${sourceLabelMock[name]} : ${num(found.length)} domaines`)
  }
  if (ordered.length > maxHosts) limits.push(`${num(maxHosts)} domaines retenus sur ${num(ordered.length)}, plafond atteint`)
  const kept = ordered.slice(0, maxHosts)
  for (const d of kept) {
    const n = addNode(d, 'domain', '')
    for (const s of citedBy.get(d)!) if (!n.sources.includes(s)) n.sources.push(s)
    addEdge(ip, d, 'hosts')
  }

  // 3. Resolution of the domains (A, AAAA): most still point at the address, some have moved.
  if (opts.resolve && kept.length) {
    const o = (n: number) => 1 + ((h >>> n) % 250)
    const others = [
      { ip: `104.21.${o(1)}.${o(2)}`, asn: OSINT_ASNS[0] },
      { ip: `172.67.${o(3)}.${o(4)}`, asn: OSINT_ASNS[0] },
      { ip: `52.84.${o(5)}.${o(6)}`, asn: OSINT_ASNS[1] },
      { ip: `3.160.${o(7)}.${o(8)}`, asn: OSINT_ASNS[1] },
      { ip: `51.68.${o(9)}.${o(10)}`, asn: OSINT_ASNS[2] },
      { ip: `51.77.${o(11)}.${o(12)}`, asn: OSINT_ASNS[2] },
      { ip: `54.36.${o(13)}.${o(14)}`, asn: OSINT_ASNS[2] },
      { ip: `13.248.${o(15)}.${o(16)}`, asn: OSINT_ASNS[1] },
    ]
    for (let i = 0; i < kept.length; i++) {
      const d = kept[i]
      const node = c.nodes.get(d)!
      const ips: string[] = []
      if (i % 4 !== 3) ips.push(ip)
      if (i % 3 === 1 || i % 4 === 3) ips.push(others[(i + h) % others.length].ip)
      if (i % 11 === 10) ips.length = 0
      if (ips.length) {
        node.sources.push('dns')
        node.data.ips = ips.join(', ')
      }
      for (const a of ips) {
        if (a !== ip) {
          const other = others.find((x) => x.ip === a)!
          addNode(a, 'ip', 'dns', { asn: other.asn.id, asnName: other.asn.name, prefix: other.asn.prefix })
          addNode(other.asn.id, 'asn', '', { name: other.asn.name, country: other.asn.country, rir: other.asn.rir })
          addEdge(a, other.asn.id, 'asn')
        }
        addEdge(d, a, a.includes(':') ? 'aaaa' : 'a')
      }
      if (i % 8 === 7 || i === kept.length - 1) {
        await delay(80)
        if (ctl.cancelled) return finish()
        progress('resolve', i + 1, kept.length, `Résolution DNS : ${num(i + 1)} / ${num(kept.length)} domaines`)
      }
    }
  }

  // 4. Pivot (depth 2): crt.sh subdomains of the first domains found.
  if (opts.depth === 2 && sourceOK('crtsh')) {
    const first = kept.slice(0, 10)
    const crt = source('crtsh')
    for (let i = 0; i < first.length; i++) {
      await delay(120)
      if (ctl.cancelled) return finish()
      const subs = ['www', 'mail', 'shop', 'admin'].slice(0, 1 + ((h + i) % 3))
      for (const s of subs) {
        const id = `${s}.${first[i]}`
        addNode(id, 'subdomain', 'crtsh', { firstSeen: isoDays(-60 - ((h >>> i) % 900)) })
        addEdge(first[i], id, 'sub')
        crt.count++
      }
      progress('pivot', i + 1, first.length, `crt.sh : ${num(i + 1)} / ${num(first.length)} domaines`)
    }
    crt.ms = first.length * 120
  }
  return c.done()
}

const sourceLabelMock: Record<string, string> = {
  crtsh: 'crt.sh',
  otx: 'OTX',
  hackertarget: 'HackerTarget',
  internetdb: 'InternetDB',
  ripestat: 'RIPEstat',
}

/** Mock run from an ASN: name and country, then announced prefixes from RIPEstat (IPv4 first, shorter first). */
async function mockOSINTFromASN(c: MockOsintCtx): Promise<OSINTGraph> {
  const { target, h, opts, ctl, limits, addNode, addEdge, progress, source, sourceOK, finish } = c
  const n = parseASN(target)!
  const known = KNOWN_ASN[n] ?? OSINT_ASNS.find((a) => a.id === target)
  progress('enrich', 0, 1, `Recherche de ${target}`)
  await delay(rand(250, 400))
  if (ctl.cancelled) return finish()
  const root = addNode(target, 'asn', '', {
    name: known?.name ?? `EXAMPLE-AS${n}`,
    country: known?.country ?? 'DE',
    rir: (known?.rir ?? 'ripe').toUpperCase().replace(/^RIPE$/, 'RIPE NCC'),
  })
  progress('enrich', 1, 1, `${target} : ${root.data.name}`)

  if (sourceOK('ripestat')) {
    const src = source('ripestat')
    progress('sources', 0, 1, 'RIPEstat : préfixes annoncés')
    await delay(rand(400, 600))
    if (ctl.cancelled) return finish()
    const prefixes: { id: string; family: string; len: number }[] = []
    for (let i = 0; i < 20; i++) {
      const len = [16, 17, 18, 19, 20, 22, 24][(i + h) % 7]
      const a = 45 + ((h >>> (i % 9)) + i * 13) % 170
      const b = (i * 37 + h) % 256
      prefixes.push({ id: `${a}.${b}.0.0/${len}`, family: 'IPv4', len })
    }
    for (let i = 0; i < 10; i++) {
      const len = [32, 36, 40, 44, 48][(i + h) % 5]
      prefixes.push({ id: `2a0${(h + i) % 10}:${(0x1000 + ((h >>> i) * 31 + i * 257) % 0xefff).toString(16)}::/${len}`, family: 'IPv6', len })
    }
    prefixes.sort((x, y) => (x.family === y.family ? x.len - y.len : x.family === 'IPv4' ? -1 : 1))
    for (const [i, p] of prefixes.entries()) {
      addNode(p.id, 'prefix', 'ripestat', { family: p.family, firstSeen: isoDays(-200 - ((h >>> (i % 13)) % 4000)) })
      addEdge(target, p.id, 'announces')
    }
    root.data.prefixes = String(prefixes.length)
    if (!root.sources.includes('ripestat')) root.sources.push('ripestat')
    src.count = prefixes.length
    src.ms = 450 + (h % 300)
    progress('sources', 1, 1, `RIPEstat : ${num(prefixes.length)} préfixes`)
  }
  if (opts.depth === 2) limits.push('profondeur 2 sans effet pour un ASN')
  return c.done()
}

function mockBackendAndEvents(): { backend: Backend; events: Events } {
  const listeners = new Map<string, Set<(d: unknown) => void>>()
  const emit = <E extends EventName>(name: E, data: EventMap[E]) => {
    listeners.get(name)?.forEach((h) => h(structuredClone(data)))
  }
  const events: Events = {
    on(name, handler) {
      let set = listeners.get(name)
      if (!set) listeners.set(name, (set = new Set()))
      const h = handler as (d: unknown) => void
      set.add(h)
      return () => set.delete(h)
    },
  }

  let config: Config = {
    githubRepo: 'AurelienLab/NetKit',
    githubToken: '',
    checkUpdatesOnStartup: true,
    notifications: true,
    dnsIntervalSec: 30,
    pingIntervalMs: 1000,
    otxApiKey: '',
  }

  type MockMon = { info: MonitorInfo; timer?: ReturnType<typeof setInterval>; lastRun?: DNSRun; stats?: PingStats }
  const monitors = new Map<string, MockMon>()
  let seq = 0

  const list = () => [...monitors.values()].map((m) => ({ ...m.info }))
  const changed = () => emit('monitors:changed', list())
  const notify = (title: string, body: string) => {
    if (config.notifications) emit('notification', { title, body })
  }
  const touch = (m: MockMon, patch: Partial<MonitorInfo>) => {
    Object.assign(m.info, patch, { updatedAt: nowISO() })
    changed()
  }
  const newMonitor = (kind: MonitorInfo['kind'], label: string): MockMon => {
    const at = nowISO()
    const m: MockMon = {
      info: { id: `mock-${kind}-${++seq}`, kind, label, status: 'running', detail: '', startedAt: at, updatedAt: at },
    }
    monitors.set(m.info.id, m)
    return m
  }
  const stop = (m: MockMon) => {
    if (m.timer) clearInterval(m.timer)
    m.timer = undefined
  }

  // --- DNS ---------------------------------------------------------

  /** One simulated pass. `progress` in [0,1]: share of resolvers already serving the new answer. */
  function dnsPass(domain: string, qtype: string, expected: string, switchAt: number[], pass: number): DNSRun {
    const t = qtype.toUpperCase()
    const fresh = expected || NEW_ANSWERS[t] || NEW_ANSWERS.A
    const stale = OLD_ANSWERS[t] || OLD_ANSWERS.A
    const raw = MOCK_RESOLVERS.map((resolver, i) => {
      const rttMs = round1(rand(8, 60) + (resolver.country === 'Australie' || resolver.country === 'Japon' ? 180 : 0))
      // A transient timeout now and then, never on the last passes.
      if (pass < 7 && Math.random() < 0.04) {
        return { resolver, answers: [], ttl: 0, rttMs: 3000, error: 'délai dépassé (3 s)', state: 'error' as DNSState }
      }
      const updated = pass >= switchAt[i]
      if (!updated && i % 9 === 4 && pass < 3) {
        return { resolver, answers: [], ttl: 0, rttMs, error: '', state: 'nodata' as DNSState }
      }
      const answer = updated ? fresh : stale
      const ttl = updated ? 300 : Math.max(0, 3600 - pass * 350)
      return { resolver, answers: [answer], ttl, rttMs, error: '', state: 'mismatch' as DNSState }
    })
    // Reference answer: expected value, or majority answer when none is given.
    let ref = expected
    if (!ref) {
      const counts = new Map<string, number>()
      raw.forEach((r) => r.answers.forEach((a) => counts.set(norm(a), (counts.get(norm(a)) ?? 0) + 1)))
      ref = [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? ''
    }
    const results: DNSResult[] = raw.map((r) => {
      if (r.state === 'error' || r.state === 'nodata') return r
      return { ...r, state: r.answers.some((a) => norm(a) === norm(ref)) ? 'match' : 'mismatch' }
    })
    const upToDate = results.filter((r) => r.state === 'match').length
    const considered = results.filter((r) => r.state !== 'error')
    return {
      at: nowISO(),
      domain,
      type: t,
      expected,
      results,
      upToDate,
      total: results.length,
      converged: considered.length > 0 && considered.every((r) => r.state === 'match'),
    }
  }

  // Resolvers switch between pass 1 and pass 9, so a monitor converges in ~10 passes.
  const switchSchedule = () => MOCK_RESOLVERS.map((_, i) => (i < 3 ? 0 : 1 + Math.floor(Math.random() * 9)))

  // --- Ping --------------------------------------------------------

  function startPing(m: MockMon, target: string, intervalMs: number, proto: PingProto, port: number) {
    const ip = /^\d+\.\d+\.\d+\.\d+$/.test(target) ? target : '93.184.215.14'
    const rtts: number[] = []
    const stats: PingStats = {
      target,
      ip,
      proto,
      sent: 0,
      recv: 0,
      lossPct: 0,
      lastMs: 0,
      minMs: 0,
      avgMs: 0,
      maxMs: 0,
      jitterMs: 0,
      consecutiveLost: 0,
    }
    m.stats = stats
    let lastStatsEmit = 0
    let alerted = false
    // Targets containing "panne" go silent after 15 packets, to exercise the loss notification.
    const goesDown = /panne/i.test(target)

    m.timer = setInterval(() => {
      const seqNo = stats.sent++
      const down = goesDown && seqNo >= 15 && seqNo < 30
      const lost = down || Math.random() < 0.015
      let rtt = 0
      if (!lost) {
        rtt = 12 + (Math.random() + Math.random() + Math.random() - 1.5) * 2.2
        if (Math.random() < 0.05) rtt += rand(25, 70) // occasional spike
        if (proto === 'tcp') rtt += 1.5
        rtt = round1(Math.max(0.4, rtt))
        rtts.push(rtt)
        stats.recv++
        stats.lastMs = rtt
        stats.minMs = stats.minMs ? Math.min(stats.minMs, rtt) : rtt
        stats.maxMs = Math.max(stats.maxMs, rtt)
        stats.avgMs = round1(rtts.reduce((a, b) => a + b, 0) / rtts.length)
        if (rtts.length > 1) {
          let s = 0
          for (let i = 1; i < rtts.length; i++) s += Math.abs(rtts[i] - rtts[i - 1])
          stats.jitterMs = round1(s / (rtts.length - 1))
        }
        if (alerted) {
          alerted = false
          notify('NetKit', `${target} répond de nouveau`)
        }
        stats.consecutiveLost = 0
      } else {
        stats.consecutiveLost++
        if (stats.consecutiveLost === 5) {
          alerted = true
          notify('NetKit', `${target} ne répond plus`)
        }
      }
      stats.lossPct = round1(((stats.sent - stats.recv) / stats.sent) * 100)
      const packet: Packet = { seq: seqNo, rttMs: rtt, ttl: lost ? 0 : 56, at: nowISO(), lost }
      emit('ping:packet', { monitorId: m.info.id, packet })
      const now = Date.now()
      if (now - lastStatsEmit >= 1000) {
        lastStatsEmit = now
        emit('ping:stats', { monitorId: m.info.id, stats: { ...stats } })
        touch(m, { detail: `${num(stats.avgMs, 1)} ms moy. · ${pct(stats.lossPct)} de perte` })
      }
    }, intervalMs)
  }

  const scans = new Map<string, { cancelled: boolean }>()
  const osintRuns = new Map<string, { cancelled: boolean }>()

  const backend: Backend = {
    async GetVersion() {
      return 'dev'
    },
    async GetConfig() {
      return { ...config }
    },
    async SaveConfig(cfg) {
      await delay(150)
      config = { ...cfg }
    },
    async TestNotification() {
      emit('notification', { title: 'NetKit', body: 'Notification de test : tout fonctionne.' })
    },

    async ListMonitors() {
      return list()
    },
    async StopMonitor(id) {
      const m = monitors.get(id)
      if (!m) return
      stop(m)
      if (m.info.status === 'running') touch(m, { status: 'stopped' })
    },
    async RemoveMonitor(id) {
      const m = monitors.get(id)
      if (!m) return
      stop(m)
      monitors.delete(id)
      changed()
    },

    async DNSResolvers() {
      return MOCK_RESOLVERS.map((r) => ({ ...r }))
    },
    async DNSQuery(domain, qtype, expected) {
      if (!domain.trim()) throw 'domaine vide'
      await delay(rand(300, 700))
      return dnsPass(domain.trim(), qtype, expected.trim(), switchSchedule(), Math.floor(rand(1, 9)))
    },
    async DNSStartMonitor(domain, qtype, expected, intervalSec) {
      domain = domain.trim()
      if (!domain) throw 'domaine vide'
      if (intervalSec < 5) throw "l'intervalle doit être d'au moins 5 s"
      const m = newMonitor('dnsprop', `${domain} ${qtype.toUpperCase()}`)
      const schedule = switchSchedule()
      let pass = 0
      const runOnce = () => {
        const run = dnsPass(domain, qtype, expected.trim(), schedule, pass++)
        m.lastRun = run
        emit('dnsprop:run', { monitorId: m.info.id, run })
        const detail = `${run.upToDate} / ${run.total} résolveurs à jour`
        if (run.converged) {
          stop(m)
          touch(m, { status: 'converged', detail })
          notify('Propagation terminée', `${domain} ${run.type}`)
        } else {
          touch(m, { detail })
        }
      }
      // The mock uses a short interval so that a full propagation is visible in about 15 s.
      const mockInterval = Math.min(intervalSec * 1000, 1500)
      setTimeout(runOnce, 200)
      m.timer = setInterval(runOnce, mockInterval)
      m.info.detail = 'première passe en cours'
      changed()
      return { ...m.info }
    },
    async DNSLastRun(id) {
      const run = monitors.get(id)?.lastRun
      if (!run) throw 'aucune passe pour ce moniteur'
      return structuredClone(run)
    },

    async PingStart(target, intervalMs, proto, port) {
      target = target.trim()
      if (!target) throw 'cible vide'
      // Simulates a missing ICMP privilege, so that the TCP fallback banner can be tested.
      if (proto === 'icmp' && /icmp-bloque/i.test(target)) {
        throw "privilèges : socket ICMP refusée (simulation), utilisez le mode TCP"
      }
      if (proto === 'tcp' && !(port > 0 && port < 65536)) throw 'port invalide'
      const label = proto === 'tcp' ? `${target}:${port} TCP` : `${target} ICMP`
      const m = newMonitor('ping', label)
      m.info.detail = 'en attente du premier paquet'
      startPing(m, target, Math.max(200, intervalMs), proto, port)
      changed()
      return { ...m.info }
    },
    async PingStats(id) {
      const s = monitors.get(id)?.stats
      if (!s) throw 'moniteur inconnu'
      return { ...s }
    },

    async CheckUpdate() {
      await delay(600)
      if (!config.githubRepo.trim()) {
        return {
          current: 'dev',
          latest: '',
          available: false,
          url: '',
          notes: '',
          error: 'aucun dépôt configuré',
          checkedAt: nowISO(),
        }
      }
      return {
        current: 'dev',
        latest: 'v0.2.0',
        available: true,
        url: `https://github.com/${config.githubRepo}/releases/tag/v0.2.0`,
        notes:
          '- Propagation DNS : repli TCP pour les réponses tronquées\n- Ping : calcul de la gigue corrigé\n- Réglages : test des notifications',
        error: '',
        checkedAt: nowISO(),
      }
    },
    async ApplyUpdate() {
      await delay(1800)
    },

    async DNSInspect(domain, resolverAddr) {
      if (!domain.trim()) throw 'domaine vide'
      if (/\s|^https?:\/\//i.test(domain.trim())) throw 'domaine invalide'
      await delay(rand(300, 900))
      return mockDNSInspect(domain, resolverAddr.trim())
    },
    async WhoisLookup(query) {
      if (!query.trim()) throw 'requête vide'
      await delay(rand(300, 900))
      return mockWhois(query)
    },
    async TLSInspect(host, port, serverName) {
      if (!host.trim()) throw 'hôte vide'
      if (port < 0 || port > 65535 || !Number.isInteger(port)) throw 'port invalide'
      await delay(rand(300, 900))
      if (/injoignable|timeout/i.test(host)) throw `connexion impossible à ${host.trim()}:${port || 443} : délai dépassé (8 s)`
      return mockTLS(host, port, serverName)
    },
    async HTTPInspect(rawURL, opts) {
      const report = mockHTTP(rawURL, opts)
      await delay(report.totalMs ? Math.min(report.totalMs + rand(100, 300), 2500) : 1200)
      return report
    },
    async CIDRInfo(input) {
      return mockCIDRInfo(input)
    },
    async CIDRSplit(cidr, newPrefix) {
      return mockCIDRSplit(cidr, newPrefix)
    },
    async PortScan(scanId, host, portSpec, timeoutMs) {
      const target = host.trim().toLowerCase()
      if (!target) throw 'hôte vide'
      if (/\s|\//.test(target)) throw `hôte invalide : ${host.trim()}`
      if (!Number.isInteger(timeoutMs) || timeoutMs < 200 || timeoutMs > 5000) throw 'délai invalide : 200 à 5000 ms'
      if (scans.has(scanId)) throw `test déjà en cours : ${scanId}`
      const ports = parsePortSpec(portSpec)
      await delay(rand(80, 200))
      if (/inconnu|nxdomain/.test(target)) throw `résolution impossible : ${target}`
      const ctl = { cancelled: false }
      scans.set(scanId, ctl)
      const started = Date.now()
      const ip = parseIP(target)?.value !== undefined ? target : `203.0.113.${10 + (hash(target) % 200)}`
      const down = /down/.test(target)
      const results: PortResult[] = []
      // Completion order: answers first, time-outs a little later.
      const order = [...ports].sort((a, b) => (MOCK_FILTERED.has(a) ? 1 : 0) - (MOCK_FILTERED.has(b) ? 1 : 0))
      try {
        for (const port of order) {
          if (ctl.cancelled) break
          await delay(15)
          if (ctl.cancelled) break
          const state: PortState =
            down || MOCK_FILTERED.has(port) || hash(`${target}:${port}`) % 41 === 0
              ? 'filtered'
              : MOCK_OPEN.has(port)
                ? 'open'
                : 'closed'
          const result: PortResult = {
            port,
            state,
            service: MOCK_SERVICES[port] ?? '',
            rttMs: state === 'filtered' ? timeoutMs : round1(rand(state === 'open' ? 12 : 8, 45)),
          }
          results.push(result)
          emit('ports:progress', { scanId, done: results.length, total: ports.length, result })
        }
      } finally {
        scans.delete(scanId)
      }
      const count = (st: PortState) => results.filter((r) => r.state === st).length
      return {
        scanId,
        at: nowISO(),
        host: target,
        ip,
        spec: portSpec.trim(),
        total: ports.length,
        done: results.length,
        open: count('open'),
        closed: count('closed'),
        filtered: count('filtered'),
        results: results.sort((a, b) => a.port - b.port),
        durationMs: Date.now() - started,
        cancelled: ctl.cancelled,
      }
    },
    async PortScanCancel(scanId) {
      const ctl = scans.get(scanId)
      if (ctl) ctl.cancelled = true
    },
    async OSINTMap(runId, target, opts) {
      const t = target.trim()
      if (!t) throw 'point de départ vide'
      const d = normalizeTarget(t)
      if (
        detectTargetKind(t) === 'domain' &&
        !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(d)
      )
        throw `point de départ invalide : ${t} n'est ni un domaine, ni une IP, ni un ASN`
      if (opts.depth !== 1 && opts.depth !== 2) throw 'profondeur invalide : 1 ou 2'
      if (osintRuns.has(runId)) throw `collecte déjà en cours : ${runId}`
      const ctl = { cancelled: false }
      osintRuns.set(runId, ctl)
      try {
        return await mockOSINT(runId, d, opts, config.otxApiKey.trim(), ctl, (e) => emit('osint:progress', e))
      } finally {
        osintRuns.delete(runId)
      }
    },
    async OSINTCancel(runId) {
      const ctl = osintRuns.get(runId)
      if (ctl) ctl.cancelled = true
    },
  }

  // Simulated startup update check.
  setTimeout(async () => {
    if (!config.checkUpdatesOnStartup) return
    const info = await backend.CheckUpdate()
    if (info.available) emit('update:available', info)
  }, 2500)

  return { backend, events }
}

/* ------------------------------------------------------------------ */

const impl = isWails ? { backend: wailsBackend(), events: wailsEvents() } : mockBackendAndEvents()

export const api: Backend = impl.backend
export const events: Events = impl.events
