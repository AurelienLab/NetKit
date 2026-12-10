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

/** Parses an ISO date; years before minYear (Go zero time, placeholders) count as absent. */
function toDate(s: string, minYear = 2000): Date | null {
  if (!s) return null
  const d = new Date(s)
  return Number.isNaN(d.getTime()) || d.getFullYear() < minYear ? null : d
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

/** Calendar date, "12 mars 2025". Accepts old dates (root certificates, early domains). */
export function day(s: string): string {
  const d = toDate(s, 1971)
  return d ? d.toLocaleDateString('fr-FR', { day: 'numeric', month: 'short', year: 'numeric' }) : '–'
}

/** Whole days from now until s (negative when past); null when s is absent. */
export function daysUntil(s: string, now = Date.now()): number | null {
  const d = toDate(s, 1971)
  if (!d) return null
  return Math.floor((d.getTime() - now) / 86_400_000)
}

/** "dans 212 jours", "aujourd’hui", "expiré depuis 3 jours" for a day count. */
export function relDays(days: number | null | undefined, pastWord = 'expiré'): string {
  if (days === null || days === undefined || !Number.isFinite(days)) return '–'
  if (days === 0) return 'aujourd’hui'
  if (days > 0) return `dans ${plural(days, 'jour', 'jours')}`
  return `${pastWord} depuis ${plural(-days, 'jour', 'jours')}`
}

/** "il y a 3 ans", "il y a 4 mois", "il y a 12 jours" for a past date. */
export function age(s: string, now = Date.now()): string {
  const n = daysUntil(s, now)
  if (n === null) return '–'
  const d = -n
  if (d < 0) return 'à venir'
  if (d < 60) return `il y a ${plural(d, 'jour', 'jours')}`
  if (d < 730) return `il y a ${num(Math.floor(d / 30.44))} mois`
  return `il y a ${num(Math.floor(d / 365.25))} ans`
}
