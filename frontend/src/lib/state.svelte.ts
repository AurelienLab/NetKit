// Shared UI state, fed by backend events. Pages read it; actions go through `api`.

import { api, events, errorMessage } from './api'
import type { DNSRun, MonitorInfo, Packet, PageName, PingStats, UpdateInfo } from './types'

export const MAX_PACKETS = 120
const MAX_HISTORY = 200
const MAX_LOG = 50

export type ToastKind = 'info' | 'success' | 'warning' | 'error'
export type Toast = { id: number; title: string; body: string; kind: ToastKind }

/** One point of the convergence curve of a DNS monitor. */
export type ConvergencePoint = { at: string; upToDate: number; total: number }

export type LogEntry = { id: number; at: string; kind: 'dnsprop' | 'ping' | 'app'; label: string; summary: string }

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
