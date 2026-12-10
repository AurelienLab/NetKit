// Typed facade over the Wails bindings (window.go.main.App.*) and runtime events.
// When the page runs outside Wails (plain browser via `npm run dev`), a full mock is used instead.

import type {
  Config,
  DNSResult,
  DNSRun,
  DNSState,
  EventMap,
  EventName,
  MonitorInfo,
  Packet,
  PingProto,
  PingStats,
  Resolver,
  UpdateInfo,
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
  } as Backend
}

function wailsEvents(): Events {
  return {
    on(name, handler) {
      let active = true
      const wrapped = (...data: unknown[]) => {
        if (active) handler(data[0] as never)
      }
      runtimePromise ??= loadFirst(runtimeModules)
      void runtimePromise.then((rt) => {
        const onMultiple = rt.EventsOnMultiple ?? w.runtime?.EventsOnMultiple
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
