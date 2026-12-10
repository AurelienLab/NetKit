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

export type EventMap = {
  'monitors:changed': MonitorInfo[]
  'dnsprop:run': DNSRunEvent
  'ping:packet': PingPacketEvent
  'ping:stats': PingStatsEvent
  'update:available': UpdateInfo
  notification: NotificationEvent
}

export type EventName = keyof EventMap

export type PageName = 'home' | 'dns' | 'ping' | 'settings'
