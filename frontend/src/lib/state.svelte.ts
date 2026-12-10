// Shared UI state, fed by backend events. Pages read it; actions go through `api`.

import { api, clipboardSet, events, errorMessage } from './api'
import { daysUntil, num } from './format'
import { graphCounts, graphTarget, mapLabel, mergeDelta, mergeGraph, targetTitle } from './osint'
import { detectTargetKind, normalizeTarget } from './target'
import type {
  DNSReport,
  DNSRun,
  HTTPOptions,
  HTTPReport,
  MonitorInfo,
  OSINTGraph,
  OSINTOptions,
  OSINTStage,
  OSINTTargetKind,
  Packet,
  PageName,
  PingStats,
  PortResult,
  ScanReport,
  TLSReport,
  UpdateInfo,
  WhoisReport,
} from './types'

export const MAX_PACKETS = 120
const MAX_HISTORY = 200
const MAX_LOG = 50
export const MAX_REPORTS = 20

export type ToastKind = 'info' | 'success' | 'warning' | 'error'
export type Toast = { id: number; title: string; body: string; kind: ToastKind }

/** One point of the convergence curve of a DNS monitor. */
export type ConvergencePoint = { at: string; upToDate: number; total: number }

export type LogKind = 'dnsprop' | 'ping' | 'dnsinspect' | 'whois' | 'tls' | 'http' | 'ports' | 'osint' | 'app'
export type LogEntry = { id: number; at: string; kind: LogKind; label: string; summary: string }

/** HTTP report with the options it was run with (for the curl equivalent). */
export type HTTPRun = HTTPReport & { options: HTTPOptions }

/** One-off tools whose reports are kept for the session. */
export type ReportMap = {
  dnsinspect: DNSReport
  whois: WhoisReport
  tls: TLSReport
  http: HTTPRun
  ports: ScanReport
  osint: OSINTGraph
}

/** Port scan in progress, fed by `ports:progress`. */
export type ScanState = { id: string; host: string; done: number; total: number; results: PortResult[] }
/** OSINT collection in progress, fed by `osint:progress`; stage is '' until the first event. */
export type OsintRunState = {
  runId: string
  /** Starting point (domain, IP or "AS<n>") and its detected kind. */
  target: string
  kind: OSINTTargetKind
  stage: OSINTStage | ''
  done: number
  total: number
  message: string
}
/** Extension of the displayed map from one of its nodes (v0.6.0): `baseId` is the history item being extended. */
export type OsintExtensionState = OsintRunState & { baseId: number }
/** Value handed to a tool page by a pivot, read once when the page mounts. */
export type Prefill = { dnsinspect?: string; whois?: string; tls?: string; osint?: string }
export type ReportTool = keyof ReportMap
export type ReportItem<T> = { id: number; at: string; label: string; summary: string; report: T }
/** Report shown on the page (id of a history item) and the last MAX_REPORTS reports, newest first. */
export type ReportSlot<T> = { currentId: number; history: ReportItem<T>[] }

export const app = $state({
  page: 'home' as PageName,
  monitors: [] as MonitorInfo[],
  /** Last DNS pass per monitor. */
  dnsRuns: {} as Record<string, DNSRun>,
  /** Convergence history per DNS monitor. */
  dnsHistory: {} as Record<string, ConvergencePoint[]>,
  /** Ping stats and the last MAX_PACKETS packets per monitor. */
  pingStats: {} as Record<string, PingStats>,
  pingPackets: {} as Record<string, Packet[]>,
  /** Monitor shown on each tool page. */
  selectedDns: '' as string,
  selectedPing: '' as string,
  toasts: [] as Toast[],
  log: [] as LogEntry[],
  update: null as UpdateInfo | null,
  reports: {
    dnsinspect: { currentId: 0, history: [] } as ReportSlot<DNSReport>,
    whois: { currentId: 0, history: [] } as ReportSlot<WhoisReport>,
    tls: { currentId: 0, history: [] } as ReportSlot<TLSReport>,
    http: { currentId: 0, history: [] } as ReportSlot<HTTPRun>,
    ports: { currentId: 0, history: [] } as ReportSlot<ScanReport>,
    osint: { currentId: 0, history: [] } as ReportSlot<OSINTGraph>,
  },
  /** Port scan in progress (one at a time), null otherwise. */
  scan: null as ScanState | null,
  /** OSINT collection in progress (one at a time), null otherwise. */
  osint: null as OsintRunState | null,
  /** Extension of a map in progress (never at the same time as `osint`), null otherwise. */
  osintExtension: null as OsintExtensionState | null,
  prefill: {} as Prefill,
})

export function activeCount(): number {
  return app.monitors.filter((m) => m.status === 'running').length
}

export function monitorsOf(kind: MonitorInfo['kind']): MonitorInfo[] {
  return app.monitors.filter((m) => m.kind === kind)
}

export function navigate(page: PageName, monitorId?: string) {
  if (monitorId) {
    const m = app.monitors.find((x) => x.id === monitorId)
    if (m?.kind === 'dnsprop') app.selectedDns = monitorId
    if (m?.kind === 'ping') app.selectedPing = monitorId
  }
  app.page = page
}

let toastSeq = 0
export function toast(title: string, body = '', kind: ToastKind = 'info', ttlMs = 6000) {
  const id = ++toastSeq
  app.toasts.push({ id, title, body, kind })
  if (app.toasts.length > 4) app.toasts.shift()
  if (ttlMs > 0) setTimeout(() => dismissToast(id), ttlMs)
}

export function dismissToast(id: number) {
  const i = app.toasts.findIndex((t) => t.id === id)
  if (i >= 0) app.toasts.splice(i, 1)
}

/* ---------- One-off reports ---------- */

export function dnsSummary(r: DNSReport): string {
  if (r.results.length && r.results.every((t) => t.status === 'nxdomain')) return 'NXDOMAIN'
  const parts = r.results
    .filter((t) => t.status === 'ok' && t.type !== 'SOA')
    .map((t) => `${t.type} ${t.records.filter((x) => t.type === 'DMARC' || x.type === t.type).length}`)
  const errors = r.results.filter((t) => t.status === 'error').length
  if (errors) parts.push(`${errors} en erreur`)
  if (r.dnssec) parts.push('DNSSEC')
  return parts.join(' · ') || 'aucun enregistrement'
}

export function whoisSummary(r: WhoisReport): string {
  if (r.domain) {
    const d = r.domain
    const days = daysUntil(d.expires)
    const exp =
      days === null ? 'expiration inconnue' : days < 0 ? `expiré depuis ${num(-days)} j` : `expire dans ${num(days)} j`
    return `${d.registrar || 'Registrar inconnu'} · ${exp}`
  }
  if (r.ip) {
    const i = r.ip
    return [i.asn ? `AS${i.asn}${i.asnName ? ` ${i.asnName}` : ''}` : '', i.cidr || i.start, i.country]
      .filter(Boolean)
      .join(' · ')
  }
  if (r.asn) return [`AS${r.asn.number}`, r.asn.name, r.asn.country].filter(Boolean).join(' · ')
  return r.warning || 'aucune donnée'
}

export function tlsSummary(r: TLSReport): string {
  const proto = r.protocol || 'TLS'
  if (r.expired || r.daysLeft < 0) return `${proto} · expiré depuis ${num(Math.abs(r.daysLeft))} j`
  return `${proto} · ${r.valid ? 'valide' : 'invalide'} · ${num(r.daysLeft)} j`
}

export function httpSummary(r: HTTPReport): string {
  const last = r.hops[r.hops.length - 1]
  if (!last) return r.error ? `échec · ${r.error}` : 'aucune réponse'
  const parts = [`${num(r.hops.length)} saut${r.hops.length > 1 ? 's' : ''}`, String(last.status)]
  if (r.redirectLoop) parts.push('boucle')
  else if (r.tooManyRedirects) parts.push('trop de redirections')
  else if (r.error) parts.push('erreur')
  parts.push(`sécurité ${r.security.score}/6`)
  return parts.join(' · ')
}

export function portsSummary(r: ScanReport): string {
  const s = `${num(r.open)} ouvert${r.open > 1 ? 's' : ''} / ${num(r.done)} testé${r.done > 1 ? 's' : ''}`
  return r.cancelled ? `${s} · annulé` : s
}

/**
 * Journal summary: "37 hôtes · 12 IP · 4 ASN · 2 signalés" for a domain, prefixed by the starting point otherwise:
 * "IP 203.0.113.5 : 12 domaines · 8 IP · 3 ASN", "AS13335 : 30 préfixes".
 */
export function osintSummary(g: OSINTGraph): string {
  const c = graphCounts(g)
  const s = (n: number, word: string) => `${num(n)} ${word}${n > 1 ? 's' : ''}`
  const parts =
    g.kind === 'asn'
      ? [s(c.prefixes, 'préfixe')]
      : g.kind === 'ip'
        ? [s(c.domains, 'domaine'), `${num(c.ips)} IP`, `${num(c.asns)} ASN`]
        : [s(c.hosts, 'hôte'), `${num(c.ips)} IP`, `${num(c.asns)} ASN`]
  if (c.flagged) parts.push(s(c.flagged, 'signalé'))
  if (g.cancelled) parts.push('annulé')
  const text = parts.join(' · ')
  return g.kind === 'ip' || g.kind === 'asn' ? `${targetTitle(g)} : ${text}` : text
}

const reportMeta: { [K in ReportTool]: { label: (r: ReportMap[K]) => string; summary: (r: ReportMap[K]) => string } } = {
  dnsinspect: { label: (r) => r.domain, summary: dnsSummary },
  whois: { label: (r) => r.query, summary: whoisSummary },
  tls: { label: (r) => `${r.host}:${r.port}`, summary: tlsSummary },
  http: { label: (r) => r.url, summary: httpSummary },
  ports: { label: (r) => r.host, summary: portsSummary },
  osint: { label: mapLabel, summary: osintSummary },
}

let reportSeq = 0

/** Stores a completed report as the current one, in the history and in the journal. */
export function recordReport<K extends ReportTool>(tool: K, report: ReportMap[K]) {
  const meta = reportMeta[tool]
  const item: ReportItem<ReportMap[K]> = {
    id: ++reportSeq,
    at: report.at || new Date().toISOString(),
    label: meta.label(report),
    summary: meta.summary(report),
    report,
  }
  const slot = app.reports[tool] as ReportSlot<ReportMap[K]>
  slot.history.unshift(item)
  if (slot.history.length > MAX_REPORTS) slot.history.length = MAX_REPORTS
  slot.currentId = item.id
  logEntry(tool, item.label, item.summary, item.at)
}

/** Report currently displayed for a tool, or null. */
export function currentReport<K extends ReportTool>(tool: K): ReportMap[K] | null {
  const slot = app.reports[tool] as ReportSlot<ReportMap[K]>
  return slot.history.find((h) => h.id === slot.currentId)?.report ?? null
}

export function showReport(tool: ReportTool, id: number) {
  app.reports[tool].currentId = id
}

/** Copies text to the clipboard with a toast either way. */
export async function copyText(text: string, what = 'Texte') {
  try {
    await clipboardSet(text)
    toast('Copié', `${what} copié dans le presse-papiers.`, 'success', 3000)
  } catch (e) {
    toast('Copie impossible', errorMessage(e), 'error')
  }
}

/* ---------- Port scan ---------- */

/**
 * Runs a port scan; lives here rather than in the page so that leaving the page does not lose it.
 * Returns the error message, or '' on success (cancellation included).
 */
export async function startScan(host: string, portSpec: string, timeoutMs: number): Promise<string> {
  if (app.scan) return 'un test est déjà en cours'
  const id = crypto.randomUUID()
  app.scan = { id, host, done: 0, total: 0, results: [] }
  try {
    recordReport('ports', await api.PortScan(id, host, portSpec, timeoutMs))
    return ''
  } catch (e) {
    return errorMessage(e)
  } finally {
    if (app.scan?.id === id) app.scan = null
  }
}

export async function cancelScan() {
  if (!app.scan) return
  try {
    await api.PortScanCancel(app.scan.id)
  } catch (e) {
    toast('Annulation impossible', errorMessage(e), 'error')
  }
}

/* ---------- OSINT map ---------- */

/**
 * Runs a passive collection from a domain, an IP or an ASN; lives in state so that leaving the page does not
 * lose it. Returns the error or ''.
 */
export async function startOsint(target: string, opts: OSINTOptions): Promise<string> {
  if (app.osint || app.osintExtension) return 'une collecte est déjà en cours'
  const runId = crypto.randomUUID()
  app.osint = { runId, target: normalizeTarget(target), kind: detectTargetKind(target), stage: '', done: 0, total: 0, message: '' }
  try {
    recordReport('osint', await api.OSINTMap(runId, target, opts))
    return ''
  } catch (e) {
    return errorMessage(e)
  } finally {
    if (app.osint?.runId === runId) app.osint = null
  }
}

export async function cancelOsint() {
  if (!app.osint) return
  try {
    await api.OSINTCancel(app.osint.runId)
  } catch (e) {
    toast('Annulation impossible', errorMessage(e), 'error')
  }
}

/** True while a collection or an extension runs: one OSINT run at a time. */
export const osintBusy = () => app.osint !== null || app.osintExtension !== null

/**
 * Extends the displayed map from one of its nodes (v0.6.0): runs OSINTMap on `target` with a fresh run id, then
 * merges the graph received (partial on cancellation) into the history item, updated in place. Returns the error or ''.
 */
export async function extendOsint(target: string, opts: OSINTOptions): Promise<string> {
  if (osintBusy()) return 'une collecte est déjà en cours'
  const slot = app.reports.osint
  const baseId = slot.currentId
  if (!slot.history.some((h) => h.id === baseId)) return 'aucune carte à étendre'
  const runId = crypto.randomUUID()
  app.osintExtension = {
    runId,
    baseId,
    target: normalizeTarget(target),
    kind: detectTargetKind(target),
    stage: '',
    done: 0,
    total: 0,
    message: '',
  }
  try {
    const extension = await api.OSINTMap(runId, target, opts)
    // Looked up again: the history may have been reordered while the extension ran.
    const item = slot.history.find((h) => h.id === baseId)
    if (!item) return 'la carte d’origine n’est plus dans l’historique'
    const before = $state.snapshot(item.report) as OSINTGraph
    const merged = mergeGraph(before, extension)
    const delta = mergeDelta(before, merged)
    item.report = merged
    item.label = mapLabel(merged)
    item.summary = osintSummary(merged)
    const s = (n: number, word: string) => `+${num(n)} ${word}${n > 1 ? 's' : ''}`
    logEntry(
      'osint',
      item.label,
      `Extension depuis ${graphTarget(extension)} : ${s(delta.nodes, 'nœud')} · ${s(delta.edges, 'relation')}` +
        (extension.cancelled ? ' · annulée' : ''),
    )
    return ''
  } catch (e) {
    return errorMessage(e)
  } finally {
    if (app.osintExtension?.runId === runId) app.osintExtension = null
  }
}

export async function cancelOsintExtension() {
  if (!app.osintExtension) return
  try {
    await api.OSINTCancel(app.osintExtension.runId)
  } catch (e) {
    toast('Annulation impossible', errorMessage(e), 'error')
  }
}

/* ---------- Pivots between tools ---------- */

/**
 * Opens a tool page with its input prefilled. The page does not run the query by itself, except the OSINT map:
 * its prefill comes from an explicit « Cartographier depuis ce nœud » and starts the collection on mount.
 */
export function pivotTo(page: keyof Prefill, value: string) {
  app.prefill[page] = value
  navigate(page)
}

/** Reads and clears the prefill of a page; '' when there is none. */
export function takePrefill(page: keyof Prefill): string {
  const v = app.prefill[page] ?? ''
  delete app.prefill[page]
  return v
}

let logSeq = 0
export function logEntry(kind: LogEntry['kind'], label: string, summary: string, at = new Date().toISOString()) {
  app.log.unshift({ id: ++logSeq, at, kind, label, summary })
  if (app.log.length > MAX_LOG) app.log.length = MAX_LOG
}

function pushRun(id: string, run: DNSRun) {
  app.dnsRuns[id] = run
  const hist = (app.dnsHistory[id] ??= [])
  const last = hist[hist.length - 1]
  if (!last || last.at !== run.at) {
    hist.push({ at: run.at, upToDate: run.upToDate, total: run.total })
    if (hist.length > MAX_HISTORY) hist.splice(0, hist.length - MAX_HISTORY)
  }
}

function setMonitors(list: MonitorInfo[] | null) {
  const next = list ?? []
  const prev = new Map(app.monitors.map((m) => [m.id, m]))
  for (const m of next) {
    const before = prev.get(m.id)
    if (before && before.status !== m.status && m.status !== 'running') {
      const what = { converged: 'convergé', stopped: 'arrêté', error: 'en erreur', running: '' }[m.status]
      logEntry(m.kind, m.label, `Moniteur ${what}${m.detail ? ` · ${m.detail}` : ''}`)
    }
  }
  app.monitors = next
  const ids = new Set(next.map((m) => m.id))
  // Drop data of removed monitors.
  for (const rec of [app.dnsRuns, app.dnsHistory, app.pingStats, app.pingPackets] as Record<string, unknown>[]) {
    for (const k of Object.keys(rec)) if (!ids.has(k)) delete rec[k]
  }
  if (app.selectedDns && !ids.has(app.selectedDns)) app.selectedDns = ''
  if (app.selectedPing && !ids.has(app.selectedPing)) app.selectedPing = ''
  if (!app.selectedDns) app.selectedDns = next.find((m) => m.kind === 'dnsprop')?.id ?? ''
  if (!app.selectedPing) app.selectedPing = next.find((m) => m.kind === 'ping')?.id ?? ''
}

let started = false

/** Subscribes to backend events and loads the initial state. Idempotent. */
export async function init() {
  if (started) return
  started = true

  events.on('monitors:changed', (list) => setMonitors(list))
  events.on('dnsprop:run', ({ monitorId, run }) => pushRun(monitorId, run))
  events.on('ping:packet', ({ monitorId, packet }) => {
    const list = (app.pingPackets[monitorId] ??= [])
    list.push(packet)
    if (list.length > MAX_PACKETS) list.splice(0, list.length - MAX_PACKETS)
  })
  events.on('ping:stats', ({ monitorId, stats }) => {
    app.pingStats[monitorId] = stats
  })
  events.on('update:available', (info) => {
    app.update = info
    toast('Mise à jour disponible', `NetKit ${info.latest} est disponible. Voir les réglages.`, 'info', 10000)
  })
  events.on('notification', ({ title, body }) => toast(title, body, 'info'))
  events.on('ports:progress', ({ scanId, done, total, result }) => {
    const sc = app.scan
    if (!sc || sc.id !== scanId) return
    sc.done = Math.max(sc.done, done)
    sc.total = total
    sc.results.push(result)
  })
  events.on('osint:progress', ({ runId, stage, done, total, message }) => {
    const run = app.osint?.runId === runId ? app.osint : app.osintExtension?.runId === runId ? app.osintExtension : null
    if (!run) return
    run.stage = stage
    run.done = done
    run.total = total
    if (message) run.message = message
  })

  try {
    setMonitors(await api.ListMonitors())
    // After a reload (wails dev), restore what can be restored.
    await Promise.all(
      app.monitors.map(async (m) => {
        try {
          if (m.kind === 'dnsprop') pushRun(m.id, await api.DNSLastRun(m.id))
          else app.pingStats[m.id] = await api.PingStats(m.id)
        } catch {
          /* no data yet */
        }
      }),
    )
  } catch (e) {
    toast('Impossible de lister les surveillances', errorMessage(e), 'error')
  }
}

export async function stopMonitor(id: string) {
  try {
    await api.StopMonitor(id)
  } catch (e) {
    toast('Arrêt impossible', errorMessage(e), 'error')
  }
}

export async function removeMonitor(id: string) {
  try {
    await api.RemoveMonitor(id)
  } catch (e) {
    toast('Retrait impossible', errorMessage(e), 'error')
  }
}
