// Typed facade over the Wails bindings (window.go.main.App.*) and runtime events.
// When the page runs outside Wails (plain browser via `npm run dev`), a full mock is used instead.

import type {
  Config,
  DNSRecord,
  DNSReport,
  DNSResult,
  DNSRun,
  DNSState,
  DNSTypeResult,
  EventMap,
  EventName,
  MonitorInfo,
  Packet,
  PingProto,
  PingStats,
  Resolver,
  TLSCert,
  TLSReport,
  UpdateInfo,
  WhoisReport,
} from './types'
import { num, pct } from './format'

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
  } as Backend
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
  const asMatch = /^as(\d+)$/i.exec(query)
  if (asMatch) {
    const n = Number(asMatch[1])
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
  const v4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(query)
  if (v4 || query.includes(':')) {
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
