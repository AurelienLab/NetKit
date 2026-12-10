// OSINT map helpers shared by the page and the graph: French labels, colours, host rows and exports.

import type { OSINTEdge, OSINTGraph, OSINTNode, OSINTNodeKind, OSINTSource, OSINTTargetKind } from './types'

const TARGET_KIND_PHRASE: Record<OSINTTargetKind, string> = { domain: 'le domaine', ip: 'l’adresse IP', asn: 'l’ASN' }

export const KIND_LABEL: Record<OSINTNodeKind, string> = {
  domain: 'Domaine',
  subdomain: 'Sous-domaine',
  ip: 'Adresse IP',
  asn: 'ASN',
  ns: 'Serveur de noms',
  mx: 'Serveur de messagerie',
  prefix: 'Préfixe',
}

/** Node colours per kind (theme variables, usable in SVG fill). */
export const KIND_COLOR: Record<OSINTNodeKind, string> = {
  domain: 'var(--accent)',
  subdomain: 'var(--text)',
  ip: 'var(--info)',
  asn: 'var(--warning)',
  ns: 'var(--muted)',
  mx: 'var(--muted)',
  prefix: 'var(--info)',
}

export const NODE_RADIUS: Record<OSINTNodeKind, number> = {
  domain: 14,
  asn: 11,
  ip: 8,
  subdomain: 6,
  ns: 6,
  mx: 6,
  prefix: 7,
}

export const EDGE_LABEL: Record<OSINTEdge['kind'], string> = {
  sub: 'sous-domaine',
  a: 'A',
  aaaa: 'AAAA',
  cname: 'CNAME',
  ns: 'NS',
  mx: 'MX',
  asn: 'ASN',
  hosts: 'héberge',
  announces: 'annonce',
}

export const SOURCE_LABEL: Record<string, string> = {
  crtsh: 'crt.sh',
  otx: 'OTX',
  hackertarget: 'HackerTarget',
  internetdb: 'InternetDB',
  ripestat: 'RIPEstat',
  dns: 'DNS',
}
/** French name of a source; an extension entry "crtsh (AS13335)" reads « crt.sh (AS13335) ». */
export function sourceLabel(name: string): string {
  const m = /^(\S+) \((.+)\)$/.exec(name)
  if (m) return `${SOURCE_LABEL[m[1]] ?? m[1]} (${m[2]})`
  return SOURCE_LABEL[name] ?? name
}

/** Documented `data` keys, in display order. */
export const DATA_LABEL: Record<string, string> = {
  firstSeen: 'Première observation',
  pulses: 'Pulses OTX',
  cname: 'CNAME',
  ips: 'Adresses',
  ptr: 'PTR',
  asn: 'ASN',
  asnName: 'Opérateur',
  prefix: 'Préfixe',
  ports: 'Ports (InternetDB)',
  hostnames: 'Noms (InternetDB)',
  vulns: 'Vulnérabilités (InternetDB)',
  tags: 'Tags',
  name: 'Nom',
  country: 'Pays',
  rir: 'Registre',
  pivot: 'Pivot',
  family: 'Famille',
  prefixes: 'Préfixes annoncés',
}

/** Keys whose values are prose rather than network data (not set in mono). */
export const PLAIN_KEYS = new Set(['firstSeen', 'pulses', 'asnName', 'tags', 'name', 'country', 'rir', 'pivot', 'vulns', 'family', 'prefixes'])

/** `data` entries of a node, documented keys first, empty values dropped. */
export function dataEntries(n: OSINTNode): { key: string; label: string; value: string }[] {
  const keys = Object.keys(n.data).filter((k) => n.data[k] !== '')
  const known = Object.keys(DATA_LABEL)
  keys.sort((a, b) => {
    const ia = known.indexOf(a)
    const ib = known.indexOf(b)
    return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b)
  })
  return keys.map((key) => ({ key, label: DATA_LABEL[key] ?? key, value: n.data[key] }))
}

export const isHostKind = (k: OSINTNodeKind) => k === 'domain' || k === 'subdomain' || k === 'ns' || k === 'mx'

export type GraphCounts = {
  hosts: number
  subdomains: number
  /** Domain nodes other than the starting point (hosted domains for an IP run). */
  domains: number
  ips: number
  asns: number
  prefixes: number
  prefixes4: number
  prefixes6: number
  flagged: number
}

export function graphCounts(g: OSINTGraph): GraphCounts {
  const c: GraphCounts = { hosts: 0, subdomains: 0, domains: 0, ips: 0, asns: 0, prefixes: 0, prefixes4: 0, prefixes6: 0, flagged: 0 }
  for (const n of g.nodes) {
    if (n.kind === 'subdomain') c.subdomains++
    if (n.kind === 'subdomain' || (g.domain && n.id === g.domain)) c.hosts++
    if (n.kind === 'domain' && n.id !== g.target) c.domains++
    if (n.kind === 'ip') c.ips++
    if (n.kind === 'asn') c.asns++
    if (n.kind === 'prefix') {
      c.prefixes++
      if (n.data.family === 'IPv6' || n.id.includes(':')) c.prefixes6++
      else c.prefixes4++
    }
    if (n.flagged) c.flagged++
  }
  return c
}

export type PrefixRow = { id: string; prefix: string; family: string; firstSeen: string; sources: string[] }

/** One row per announced prefix (ASN runs), in graph order (IPv4 first, shorter first). */
export function prefixRows(g: OSINTGraph): PrefixRow[] {
  return g.nodes
    .filter((n) => n.kind === 'prefix')
    .map((n) => ({
      id: n.id,
      prefix: n.label,
      family: n.data.family ?? (n.id.includes(':') ? 'IPv6' : 'IPv4'),
      firstSeen: n.data.firstSeen ?? '',
      sources: n.sources,
    }))
}

/** French name of the starting point, used in titles and summaries: "IP 203.0.113.5", "AS13335", "exemple.fr". */
export function targetTitle(g: Pick<OSINTGraph, 'kind' | 'target' | 'domain'>): string {
  const t = g.target || g.domain
  return g.kind === 'ip' ? `IP ${t}` : t
}

export type HostRow = {
  id: string
  host: string
  kind: OSINTNodeKind
  ips: string[]
  cname: string
  asns: string[]
  sources: string[]
  flagged: boolean
}

/** One row per host node (domain, subdomain, NS, MX): addresses from A / AAAA links, ASN from those addresses. */
export function hostRows(g: OSINTGraph): HostRow[] {
  const byId = new Map(g.nodes.map((n) => [n.id, n]))
  const ipsOf = new Map<string, string[]>()
  for (const e of g.edges) {
    if (e.kind !== 'a' && e.kind !== 'aaaa') continue
    const list = ipsOf.get(e.from) ?? []
    if (!list.includes(e.to)) list.push(e.to)
    ipsOf.set(e.from, list)
  }
  return g.nodes
    .filter((n) => isHostKind(n.kind))
    .map((n) => {
      const ips = ipsOf.get(n.id) ?? (n.data.ips ? n.data.ips.split(/,\s*/) : [])
      const asns = [...new Set(ips.map((ip) => byId.get(ip)?.data.asn ?? '').filter(Boolean))]
      return {
        id: n.id,
        host: n.label,
        kind: n.kind,
        ips,
        cname: n.data.cname ?? '',
        asns,
        sources: n.sources,
        flagged: n.flagged,
      }
    })
}

/* ---------- Extension of a map (v0.6.0) ---------- */

/** Starting point of a graph as stored in `extensions`: the target the backend normalised. */
export const graphTarget = (g: Pick<OSINTGraph, 'target' | 'domain'>) => g.target || g.domain

/** History label of a map: "another.fr", or "another.fr +2" once extended twice. */
export function mapLabel(g: Pick<OSINTGraph, 'target' | 'domain' | 'extensions'>): string {
  const n = g.extensions?.length ?? 0
  return n ? `${graphTarget(g)} +${n}` : graphTarget(g)
}

/**
 * Merges the graph of an extension run into a map, without mutating either (pure).
 * - nodes by id: an existing node keeps its kind and label, its sources are unioned, its data completed key by key
 *   (a filled key is never overwritten), flagged is ORed; new nodes are appended as they are;
 * - edges deduplicated on (from, to, kind);
 * - sources: one entry per source and per starting point, "crtsh (AS13335)" for the extension;
 * - limits prefixed "AS13335 : ", durationMs summed, cancelled ORed, truncated recomputed;
 * - target, kind, domain, runId and at of the base are kept; the extension's target is appended to `extensions`.
 */
export function mergeGraph(base: OSINTGraph, extension: OSINTGraph): OSINTGraph {
  const from = graphTarget(extension)
  const copy = (n: OSINTNode): OSINTNode => ({ ...n, sources: [...(n.sources ?? [])], data: { ...(n.data ?? {}) } })

  const nodes = base.nodes.map(copy)
  const index = new Map(nodes.map((n, i) => [n.id, i]))
  for (const n of extension.nodes) {
    const i = index.get(n.id)
    if (i === undefined) {
      index.set(n.id, nodes.length)
      nodes.push(copy(n))
      continue
    }
    const cur = nodes[i]
    for (const s of n.sources ?? []) if (!cur.sources.includes(s)) cur.sources.push(s)
    for (const [k, v] of Object.entries(n.data ?? {})) {
      if ((cur.data[k] ?? '') === '' && v !== '') cur.data[k] = v
    }
    cur.flagged = cur.flagged || n.flagged
  }

  const edgeKey = (e: OSINTEdge) => `${e.from}\u0000${e.to}\u0000${e.kind}`
  const seen = new Set<string>()
  const edges: OSINTEdge[] = []
  for (const e of [...base.edges, ...extension.edges]) {
    const k = edgeKey(e)
    if (seen.has(k)) continue
    seen.add(k)
    edges.push({ ...e })
  }

  // Extending twice from the same point replaces its entries rather than duplicating them.
  const sources: OSINTSource[] = base.sources.map((s) => ({ ...s }))
  for (const s of extension.sources) {
    const entry = { ...s, name: `${s.name} (${from})` }
    const i = sources.findIndex((x) => x.name === entry.name)
    if (i >= 0) sources[i] = entry
    else sources.push(entry)
  }

  const limits = [...base.limits, ...extension.limits.map((l) => `${from} : ${l}`)]
  const previous = base.extensions ?? []
  const extensions = previous.includes(from) || from === graphTarget(base) ? [...previous] : [...previous, from]

  return {
    ...base,
    nodes,
    edges,
    sources,
    limits,
    extensions,
    durationMs: base.durationMs + extension.durationMs,
    cancelled: base.cancelled || extension.cancelled,
    truncated: limits.length > 0 || base.truncated || extension.truncated,
  }
}

/** Nodes and edges an extension added, for the journal: "+30 nœuds · +29 relations". */
export function mergeDelta(before: OSINTGraph, after: OSINTGraph): { nodes: number; edges: number } {
  return { nodes: after.nodes.length - before.nodes.length, edges: after.edges.length - before.edges.length }
}

/* ---------- Exports ---------- */

const mdCell = (s: string) => (s || '–').replace(/\|/g, '\\|').replace(/\n/g, ' ')

export function toMarkdown(g: OSINTGraph): string {
  const c = graphCounts(g)
  const at = new Date(g.at).toLocaleString('fr-FR')
  const out: string[] = [
    `# Carte OSINT : ${targetTitle(g)}`,
    '',
    `Collecte passive du ${at} depuis ${TARGET_KIND_PHRASE[g.kind] ?? 'le domaine'} ${g.target || g.domain}, ` +
      `${(g.durationMs / 1000).toLocaleString('fr-FR', { maximumFractionDigits: 1 })} s` +
      `${g.cancelled ? ' (annulée, résultat partiel)' : ''}${g.truncated ? ' (tronquée)' : ''}.`,
    ...(g.extensions?.length
      ? ['', `Carte étendue. Points de départ : ${[graphTarget(g), ...g.extensions].join(', ')}.`]
      : []),
    '',
    '## Résumé',
    '',
    `- Nœuds : ${g.nodes.length}, relations : ${g.edges.length}`,
  ]
  if (g.kind === 'asn') {
    out.push(`- Préfixes : ${c.prefixes} (IPv4 : ${c.prefixes4}, IPv6 : ${c.prefixes6})`)
  } else {
    if (g.kind === 'ip') out.push(`- Domaines hébergés : ${c.domains}`)
    out.push(`- Sous-domaines : ${c.subdomains}`, `- Adresses IP : ${c.ips}`, `- ASN : ${c.asns}`)
  }
  out.push(`- Signalés (OTX) : ${c.flagged}`)
  if (g.limits.length) {
    out.push('', '## Plafonds atteints', '', ...g.limits.map((l) => `- ${l}`))
  }
  const hosts = hostRows(g)
  if (hosts.length) {
    out.push('', '## Hôtes', '', '| Hôte | IP | CNAME | ASN | Sources | Signalé |', '| --- | --- | --- | --- | --- | --- |')
    for (const r of hosts) {
      out.push(
        `| ${mdCell(r.host)} | ${mdCell(r.ips.join(', '))} | ${mdCell(r.cname)} | ${mdCell(r.asns.join(', '))} | ` +
          `${mdCell(r.sources.map(sourceLabel).join(', '))} | ${r.flagged ? 'oui' : ''} |`,
      )
    }
  }
  const prefixes = prefixRows(g)
  if (prefixes.length) {
    out.push('', '## Préfixes annoncés', '', '| Préfixe | Famille | Première annonce |', '| --- | --- | --- |')
    for (const p of prefixes) {
      out.push(`| ${mdCell(p.prefix)} | ${p.family} | ${mdCell(p.firstSeen ? p.firstSeen.slice(0, 10) : '')} |`)
    }
  }
  const asns = g.nodes.filter((x) => x.kind === 'asn')
  if (asns.length) {
    out.push('', '## ASN', '', '| ASN | Nom | Pays | Registre |', '| --- | --- | --- | --- |')
    for (const n of asns) {
      out.push(`| ${mdCell(n.id)} | ${mdCell(n.data.name ?? '')} | ${mdCell(n.data.country ?? '')} | ${mdCell(n.data.rir ?? '')} |`)
    }
  }
  if (!g.nodes.some((x) => x.kind === 'ip')) return finishMarkdown(out, g)
  out.push('', '## Adresses IP', '', '| IP | ASN | Opérateur | Ports | PTR | Signalé |', '| --- | --- | --- | --- | --- | --- |')
  for (const n of g.nodes.filter((x) => x.kind === 'ip')) {
    const d = n.data
    out.push(
      `| ${mdCell(n.label)} | ${mdCell(d.asn ?? '')} | ${mdCell(d.asnName ?? '')} | ${mdCell(d.ports ?? '')} | ` +
        `${mdCell(d.ptr ?? '')} | ${n.flagged ? 'oui' : ''} |`,
    )
  }
  return finishMarkdown(out, g)
}

function finishMarkdown(out: string[], g: OSINTGraph): string {
  out.push('', '## Sources', '', '| Source | État | Résultats | Durée | Erreur |', '| --- | --- | --- | --- | --- |')
  const status = { ok: 'ok', error: 'erreur', skipped: 'ignorée' }
  for (const s of g.sources) {
    out.push(
      `| ${sourceLabel(s.name)} | ${status[s.status]} | ${s.status === 'skipped' ? '–' : s.count} | ` +
        `${s.status === 'skipped' ? '–' : `${s.ms} ms`} | ${mdCell(s.error)} |`,
    )
  }
  return out.join('\n') + '\n'
}

const xml = (s: string) =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;')

export function toGraphML(g: OSINTGraph): string {
  const out = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
    '  <key id="kind" for="node" attr.name="kind" attr.type="string"/>',
    '  <key id="label" for="node" attr.name="label" attr.type="string"/>',
    '  <key id="flagged" for="node" attr.name="flagged" attr.type="boolean"/>',
    '  <key id="ekind" for="edge" attr.name="kind" attr.type="string"/>',
    '  <key id="gkind" for="graph" attr.name="kind" attr.type="string"/>',
    '  <key id="limits" for="graph" attr.name="limits" attr.type="string"/>',
    '  <key id="extensions" for="graph" attr.name="extensions" attr.type="string"/>',
    `  <graph id="${xml(g.target || g.domain)}" edgedefault="directed">`,
    `    <data key="gkind">${g.kind}</data>`,
    ...(g.limits.length ? [`    <data key="limits">${xml(g.limits.join(' ; '))}</data>`] : []),
    ...(g.extensions?.length ? [`    <data key="extensions">${xml(g.extensions.join(', '))}</data>`] : []),
  ]
  for (const n of g.nodes) {
    out.push(
      `    <node id="${xml(n.id)}"><data key="kind">${n.kind}</data><data key="label">${xml(n.label)}</data>` +
        `<data key="flagged">${n.flagged}</data></node>`,
    )
  }
  g.edges.forEach((e, i) => {
    out.push(`    <edge id="e${i}" source="${xml(e.from)}" target="${xml(e.to)}"><data key="ekind">${e.kind}</data></edge>`)
  })
  out.push('  </graph>', '</graphml>')
  return out.join('\n') + '\n'
}

export const toJSON = (g: OSINTGraph) => JSON.stringify(g, null, 2) + '\n'
