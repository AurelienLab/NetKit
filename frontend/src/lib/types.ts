// Types of the backend contract (docs/ARCHITECTURE.md). JSON as seen by the frontend.

export type MonitorKind = 'dnsprop' | 'ping'
export type MonitorStatus = 'running' | 'converged' | 'stopped' | 'error'

export type MonitorInfo = {
  id: string
  kind: MonitorKind
  label: string
  status: MonitorStatus
  detail: string
  startedAt: string
  updatedAt: string
}

export type Config = {
  githubRepo: string
  githubToken: string
  checkUpdatesOnStartup: boolean
  notifications: boolean
  dnsIntervalSec: number
  pingIntervalMs: number
  /** AlienVault OTX API key, optional (v0.5.0). */
  otxApiKey: string
}

export type Resolver = { name: string; addr: string; country: string }

export type DNSState = 'match' | 'mismatch' | 'nodata' | 'error'

export type DNSResult = {
  resolver: Resolver
  answers: string[]
  ttl: number
  rttMs: number
  error: string
  state: DNSState
}

export type DNSRun = {
  at: string
  domain: string
  type: string
  expected: string
  results: DNSResult[]
  upToDate: number
  total: number
  converged: boolean
}

export type Packet = { seq: number; rttMs: number; ttl: number; at: string; lost: boolean }

export type PingStats = {
  target: string
  ip: string
  proto: string
  sent: number
  recv: number
  lossPct: number
  lastMs: number
  minMs: number
  avgMs: number
  maxMs: number
  jitterMs: number
  consecutiveLost: number
}

export type PingProto = 'icmp' | 'tcp'

export type UpdateInfo = {
  current: string
  latest: string
  available: boolean
  url: string
  notes: string
  error: string
  checkedAt: string
}

// Event payloads
export type DNSRunEvent = { monitorId: string; run: DNSRun }
export type PingPacketEvent = { monitorId: string; packet: Packet }
export type PingStatsEvent = { monitorId: string; stats: PingStats }
export type NotificationEvent = { title: string; body: string }
/** One port tested during a PortScan, in completion order. */
export type PortsProgressEvent = { scanId: string; done: number; total: number; result: PortResult }
/** Each stage and each batch of an OSINT collection; `message` is in French. */
export type OsintProgressEvent = { runId: string; stage: OSINTStage; done: number; total: number; message: string }

export type EventMap = {
  'monitors:changed': MonitorInfo[]
  'dnsprop:run': DNSRunEvent
  'ping:packet': PingPacketEvent
  'ping:stats': PingStatsEvent
  'update:available': UpdateInfo
  notification: NotificationEvent
  'ports:progress': PortsProgressEvent
  'osint:progress': OsintProgressEvent
}

export type EventName = keyof EventMap

// dnsinspect

/** One record. `priority` is set for MX, 0 otherwise. */
export type DNSRecord = { type: string; name: string; ttl: number; value: string; priority: number }

export type DNSTypeStatus = 'ok' | 'nodata' | 'nxdomain' | 'error'

export type DNSTypeResult = {
  type: string
  name: string
  records: DNSRecord[]
  rttMs: number
  error: string
  status: DNSTypeStatus
}

export type DNSReport = {
  at: string
  domain: string
  resolverAddr: string
  results: DNSTypeResult[]
  /** PTR per A / AAAA address; absent when there is none. */
  ptr: Record<string, string>
  dnssec: boolean
  totalMs: number
}

// whois

export type WhoisDomain = {
  name: string
  handle: string
  status: string[]
  registrar: string
  registrarUrl: string
  created: string
  updated: string
  expires: string
  nameservers: string[]
  dnssec: boolean
  registrant: string
}

export type WhoisIP = {
  start: string
  end: string
  cidr: string
  name: string
  handle: string
  country: string
  org: string
  rir: string
  abuse: string
  asn: number
  asnName: string
}

export type WhoisASN = { number: number; name: string; country: string; rir: string; org: string }

export type WhoisKind = 'domain' | 'ip' | 'asn'

export type WhoisReport = {
  at: string
  query: string
  kind: WhoisKind
  source: 'rdap' | 'whois'
  server: string
  domain: WhoisDomain | null
  ip: WhoisIP | null
  asn: WhoisASN | null
  raw: string
  warning: string
}

// tlscert

export type TLSCert = {
  subject: string
  subjectOrg: string
  issuer: string
  issuerOrg: string
  serial: string
  notBefore: string
  notAfter: string
  daysLeft: number
  sans: string[]
  sigAlg: string
  keyAlg: string
  keyBits: number
  sha256: string
  isCA: boolean
}

export type TLSReport = {
  at: string
  host: string
  port: number
  serverName: string
  ip: string
  protocol: string
  cipher: string
  alpn: string
  ocspStapled: boolean
  chain: TLSCert[]
  valid: boolean
  verifyError: string
  hostnameMatch: boolean
  selfSigned: boolean
  expired: boolean
  daysLeft: number
  handshakeMs: number
}

// httpcheck

export type HTTPMethod = 'GET' | 'HEAD'

export type HTTPOptions = {
  method: HTTPMethod
  followRedirects: boolean
  /** 1..20, 10 by default. */
  maxRedirects: number
  browserUA: boolean
  insecureTLS: boolean
}

export type HTTPHop = {
  url: string
  ip: string
  status: number
  statusText: string
  protocol: string
  tls: boolean
  location: string
  redirect: boolean
  rttMs: number
  /** Lower-case keys, multiple values joined by ", ". */
  headers: Record<string, string>
  server: string
  contentType: string
  contentLength: number
  title: string
}

/** Raw values from the final response, empty when absent; score = number present, 0 to 6. */
export type SecurityHeaders = {
  hsts: string
  csp: string
  xFrameOptions: string
  xContentTypeOptions: string
  referrerPolicy: string
  permissionsPolicy: string
  score: number
}

export type HTTPReport = {
  at: string
  url: string
  finalUrl: string
  hops: HTTPHop[]
  totalMs: number
  redirectLoop: boolean
  tooManyRedirects: boolean
  security: SecurityHeaders
  error: string
}

// ports

export type CIDRInfo = {
  input: string
  cidr: string
  version: 4 | 6
  prefix: number
  address: string
  network: string
  broadcast: string
  firstHost: string
  lastHost: string
  /** Usable addresses as a decimal string (IPv6 exceeds Number). */
  hosts: string
  netmask: string
  wildcard: string
  netmaskBinary: string
  class: string
  /** "public" | "privé" | "bouclage" | "lien local" | "multicast" | "réservé" | "partagé" | "documentation" */
  scope: string
}

export type PortState = 'open' | 'closed' | 'filtered'

export type PortResult = { port: number; state: PortState; service: string; rttMs: number }

export type ScanReport = {
  scanId: string
  at: string
  host: string
  ip: string
  spec: string
  total: number
  done: number
  open: number
  closed: number
  filtered: number
  /** Sorted by port. */
  results: PortResult[]
  durationMs: number
  cancelled: boolean
}

// osint

export type OSINTSourceName = 'crtsh' | 'otx' | 'hackertarget' | 'internetdb' | 'ripestat'

/** Kind of the starting point of an OSINT run, detected like the whois query. */
export type OSINTTargetKind = 'domain' | 'ip' | 'asn'

export type OSINTOptions = {
  /** Among "crtsh" | "otx" | "hackertarget" | "internetdb" | "ripestat". */
  sources: string[]
  /** 1 or 2. */
  depth: number
  resolve: boolean
  /** 50..500 (0 → 200). */
  maxHosts: number
}

export type OSINTStage = 'sources' | 'resolve' | 'enrich' | 'pivot' | 'done'

export type OSINTNodeKind = 'domain' | 'subdomain' | 'ip' | 'asn' | 'ns' | 'mx' | 'prefix'

export type OSINTNode = {
  /** Host: lower-case name; IP: address; ASN: "AS<n>"; prefix: CIDR. */
  id: string
  kind: OSINTNodeKind
  label: string
  flagged: boolean
  /** Names of the sources that cited the node ("dns" for resolution). */
  sources: string[]
  /** Free-form facts, keys documented in docs/ARCHITECTURE.md. */
  data: Record<string, string>
}

export type OSINTEdgeKind = 'sub' | 'a' | 'aaaa' | 'cname' | 'ns' | 'mx' | 'asn' | 'hosts' | 'announces'

export type OSINTEdge = { from: string; to: string; kind: OSINTEdgeKind }

export type OSINTSource = { name: string; status: 'ok' | 'error' | 'skipped'; count: number; ms: number; error: string }

export type OSINTGraph = {
  runId: string
  at: string
  /** Starting point as typed: domain, IP or "AS<n>" (v0.5.0). */
  target: string
  kind: OSINTTargetKind
  /** Equals `target` when kind is "domain", empty otherwise. */
  domain: string
  nodes: OSINTNode[]
  edges: OSINTEdge[]
  sources: OSINTSource[]
  durationMs: number
  cancelled: boolean
  /** True when `limits` is not empty. */
  truncated: boolean
  /** Caps reached, in French (v0.5.0). */
  limits: string[]
  /**
   * Starting points this map was extended from, in order (v0.6.0). Frontend only: the backend never sends it,
   * `normalizeGraph` defaults it to [].
   */
  extensions: string[]
}

export type PageName =
  | 'home'
  | 'dns'
  | 'ping'
  | 'dnsinspect'
  | 'whois'
  | 'tls'
  | 'http'
  | 'ports'
  | 'osint'
  | 'settings'
