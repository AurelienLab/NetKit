// French number and date formatting (comma decimal, narrow no-break space for thousands).

const cache = new Map<number, Intl.NumberFormat>()

function nf(decimals: number): Intl.NumberFormat {
  let f = cache.get(decimals)
  if (!f) {
    f = new Intl.NumberFormat('fr-FR', { minimumFractionDigits: decimals, maximumFractionDigits: decimals })
    cache.set(decimals, f)
  }
  return f
}

export function num(n: number | null | undefined, decimals = 0): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return '–'
  return nf(decimals).format(n)
}

/** Milliseconds with one decimal below 100, none above. */
export function ms(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return '–'
  return `${num(n, n < 100 ? 1 : 0)} ms`
}

export function pct(n: number | null | undefined, decimals = 0): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return '–'
  return `${num(n, decimals)} %`
}

function toDate(s: string): Date | null {
  if (!s) return null
  const d = new Date(s)
  return Number.isNaN(d.getTime()) || d.getFullYear() < 2000 ? null : d
}

export function time(s: string): string {
  const d = toDate(s)
  return d ? d.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '–'
}

export function dateTime(s: string): string {
  const d = toDate(s)
  return d
    ? d.toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })
    : '–'
}

/** "il y a 3 min" style duration since s. */
export function since(s: string, now = Date.now()): string {
  const d = toDate(s)
  if (!d) return '–'
  const sec = Math.max(0, Math.round((now - d.getTime()) / 1000))
  if (sec < 60) return `${sec} s`
  const min = Math.floor(sec / 60)
  if (min < 60) return `${min} min`
  const h = Math.floor(min / 60)
  return `${h} h ${String(min % 60).padStart(2, '0')}`
}

export function plural(n: number, one: string, many: string): string {
  return `${num(n)} ${n > 1 ? many : one}`
}
