<script lang="ts" module>
  // View state kept across visits, so that coming back from a pivot shows the same node.
  const ui = $state({ tab: 'map' as 'map' | 'list', selectedId: '' })
</script>

<script lang="ts">
  import Icon from '../lib/Icon.svelte'
  import ForceGraph from '../lib/ForceGraph.svelte'
  import ReportHistory from '../lib/ReportHistory.svelte'
  import { onMount } from 'svelte'
  import {
    app,
    cancelOsint,
    cancelOsintExtension,
    copyText,
    currentReport,
    extendOsint,
    pivotTo,
    startOsint,
    takePrefill,
    type Prefill,
  } from '../lib/state.svelte'
  import { day, num, time } from '../lib/format'
  import { TARGET_KIND_LABEL, detectTargetKind } from '../lib/target'
  import {
    EDGE_LABEL,
    KIND_COLOR,
    KIND_LABEL,
    PLAIN_KEYS,
    dataEntries,
    graphCounts,
    hostRows,
    isHostKind,
    prefixRows,
    sourceLabel,
    toGraphML,
    toJSON,
    toMarkdown,
    type HostRow,
    type PrefixRow,
  } from '../lib/osint'
  import type { OSINTGraph, OSINTNode, OSINTOptions, OSINTSource, OSINTStage, OSINTTargetKind } from '../lib/types'

  /* ---------- Form ---------- */

  const SOURCES: { name: string; label: string; hint: string }[] = [
    { name: 'crtsh', label: 'crt.sh', hint: 'Journaux de transparence des certificats' },
    { name: 'otx', label: 'OTX', hint: 'DNS passif et signalements AlienVault OTX' },
    { name: 'hackertarget', label: 'HackerTarget', hint: 'Recherche d’hôtes et IP inverse (quota gratuit limité)' },
    { name: 'internetdb', label: 'InternetDB', hint: 'Ports, noms et vulnérabilités connus des IP (Shodan)' },
    { name: 'ripestat', label: 'RIPEstat', hint: 'Préfixes annoncés par un ASN et réseau d’une IP (RIPE NCC)' },
  ]
  const NOT_APPLICABLE = 'sans objet pour ce point de départ'

  // A « Cartographier depuis ce nœud » from elsewhere prefills the field and starts at once (explicit request).
  const prefilled = takePrefill('osint')
  let target = $state(prefilled || app.osint?.target || '')
  let sources = $state<Record<string, boolean>>({
    crtsh: true,
    otx: true,
    hackertarget: true,
    internetdb: true,
    ripestat: true,
  })
  let depth = $state(1)
  let resolve = $state(true)
  let formError = $state('')
  let cancelling = $state(false)
  let cancellingExtension = $state(false)

  /** A collection or an extension is running: the form is locked either way (one run at a time). */
  const running = $derived(app.osint !== null || app.osintExtension !== null)
  const extension = $derived(app.osintExtension)
  const slot = $derived(app.reports.osint)
  const report = $derived(currentReport('osint'))
  /** Kind detected while typing, like the whois; null while the field is empty. */
  const detected = $derived<OSINTTargetKind | null>(target.trim() ? detectTargetKind(target) : null)

  /**
   * Sources with no object for the detected kind are greyed out. For a domain nothing is greyed out
   * (RIPEstat is simply skipped); for an IP crt.sh only serves the depth 2 pivot; for an ASN only RIPEstat serves.
   */
  function inapplicable(name: string, kind: OSINTTargetKind | null = detected): boolean {
    if (kind === 'ip') return name === 'crtsh' && depth !== 2
    if (kind === 'asn') return name !== 'ripestat'
    return false
  }

  /** Sources that actually contribute to a run of this kind (RIPEstat brings nothing for a domain). */
  const useful = (name: string, kind: OSINTTargetKind) => !inapplicable(name, kind) && !(kind === 'domain' && name === 'ripestat')

  async function submit(e: SubmitEvent) {
    e.preventDefault()
    if (app.osint) {
      cancelling = true
      await cancelOsint()
      return
    }
    if (app.osintExtension) return
    await run()
  }

  /** Form options for a run of this kind, or the French error to show. */
  function formOptions(kind: OSINTTargetKind): OSINTOptions | string {
    const chosen = SOURCES.map((s) => s.name).filter((n) => sources[n] && !inapplicable(n, kind))
    if (!chosen.some((n) => useful(n, kind))) {
      return kind === 'asn' ? 'Cochez RIPEstat : c’est la seule source utile pour un ASN.' : 'Cochez au moins une source.'
    }
    return { sources: chosen, depth, resolve, maxHosts: 0 }
  }

  /** Validates the form and starts a collection from `target` with the current options. */
  async function run() {
    if (running) {
      formError = 'Une collecte est déjà en cours.'
      return
    }
    const t = target.trim()
    if (!t) {
      formError = 'Indiquez un domaine, une adresse IP ou un ASN, par exemple exemple.fr, 203.0.113.5 ou AS13335.'
      return
    }
    const kind = detectTargetKind(t)
    if (kind === 'domain' && (/\s|\/|:|@/.test(t) || !t.includes('.'))) {
      formError = 'Indiquez un domaine, une IP ou un ASN seul, sans schéma, chemin ni port.'
      return
    }
    const opts = formOptions(kind)
    if (typeof opts === 'string') {
      formError = opts
      return
    }
    formError = ''
    cancelling = false
    ui.selectedId = ''
    const err = await startOsint(t, opts)
    cancelling = false
    if (err) formError = err
  }

  /**
   * « Cartographier depuis ce nœud » (v0.6.0): extends the displayed map from the node with the form options; the map
   * stays visible and the graph received is merged into it. The field keeps the original starting point.
   */
  async function extendFrom(value: string) {
    if (running) return
    const opts = formOptions(detectTargetKind(value))
    if (typeof opts === 'string') {
      formError = opts
      return
    }
    formError = ''
    cancellingExtension = false
    const err = await extendOsint(value, opts)
    cancellingExtension = false
    if (err) formError = `Extension impossible : ${err}`
  }

  async function cancelExtension() {
    cancellingExtension = true
    await cancelOsintExtension()
  }

  onMount(() => {
    if (prefilled) void run()
  })

  /* ---------- Progress ---------- */

  /** Stage order per starting point, as the backend runs them. */
  const STAGES: Record<OSINTTargetKind, { id: OSINTStage; label: string }[]> = {
    domain: [
      { id: 'sources', label: 'Interrogation des sources' },
      { id: 'resolve', label: 'Résolution DNS' },
      { id: 'enrich', label: 'Enrichissement des IP' },
      { id: 'pivot', label: 'Pivot par IP inverse' },
      { id: 'done', label: 'Assemblage du graphe' },
    ],
    ip: [
      { id: 'enrich', label: 'Enrichissement de l’adresse' },
      { id: 'sources', label: 'Recherche des domaines hébergés' },
      { id: 'resolve', label: 'Résolution DNS' },
      { id: 'pivot', label: 'Sous-domaines crt.sh' },
      { id: 'done', label: 'Assemblage du graphe' },
    ],
    asn: [
      { id: 'enrich', label: 'Fiche de l’ASN' },
      { id: 'sources', label: 'Préfixes annoncés' },
      { id: 'done', label: 'Assemblage du graphe' },
    ],
  }

  type RunProgress = { kind: OSINTTargetKind; stage: OSINTStage | ''; done: number; total: number; message: string }

  function progressOf(run: RunProgress | null) {
    if (!run) return null
    const stages = STAGES[run.kind]
    const i = Math.max(0, stages.findIndex((s) => s.id === run.stage))
    const frac = run.total ? Math.min(1, run.done / run.total) : 0
    return {
      index: i,
      count: stages.length,
      label: stages[i].label,
      message: run.message || 'Démarrage de la collecte…',
      pct: run.stage === 'done' ? 100 : ((i + frac) / (stages.length - 1)) * 100,
    }
  }

  const stage = $derived(progressOf(app.osint))
  const extensionStage = $derived(progressOf(app.osintExtension))

  /* ---------- Result ---------- */

  const counts = $derived(report ? graphCounts(report) : null)
  const resolveNote = (g: OSINTGraph) =>
    g.nodes.some((n) => n.sources.includes('dns')) ? 'résolues via 1.1.1.1' : 'résolution DNS non demandée'
  const consulted = $derived(report ? report.sources.filter((s) => s.status !== 'skipped').length : 0)

  const sourceCls = (s: OSINTSource) => (s.status === 'ok' ? 'ok' : s.status === 'error' ? 'err' : 'neutral')
  const sourceText = (s: OSINTSource) =>
    s.status === 'ok' ? num(s.count) : s.status === 'error' ? 'erreur' : 'ignorée'
  const sourceTitle = (s: OSINTSource) =>
    s.status === 'error'
      ? s.error || 'Erreur'
      : s.status === 'skipped'
        ? 'Source non cochée ou sans objet pour ce point de départ'
        : `${num(s.ms)} ms`
  const reportTarget = (g: OSINTGraph) => g.target || g.domain
  /** Total announced by the ASN (data.prefixes), which may exceed the prefix nodes kept. */
  const announced = (g: OSINTGraph) => Number(g.nodes.find((n) => n.id === g.target)?.data.prefixes ?? '') || 0


  const byId = $derived(new Map((report?.nodes ?? []).map((n) => [n.id, n])))
  const selected = $derived(byId.get(ui.selectedId) ?? null)

  const relations = $derived.by(() => {
    if (!report || !selected) return []
    const out: { key: string; dir: 'out' | 'in'; kind: string; node: OSINTNode }[] = []
    report.edges.forEach((e, i) => {
      const other = e.from === selected.id ? e.to : e.to === selected.id ? e.from : ''
      const node = other ? byId.get(other) : undefined
      if (node) out.push({ key: `${i}`, dir: e.from === selected.id ? 'out' : 'in', kind: EDGE_LABEL[e.kind] ?? e.kind, node })
    })
    return out.sort((a, b) => a.node.kind.localeCompare(b.node.kind) || a.node.label.localeCompare(b.node.label))
  })

  type Pivot = { page: keyof Prefill; label: string; icon: string; value: string }
  const pivots = $derived.by((): Pivot[] => {
    const n = selected
    if (!n) return []
    if (isHostKind(n.kind)) {
      return [
        { page: 'dnsinspect', label: 'Inspecter DNS', icon: 'search', value: n.label },
        { page: 'whois', label: 'Whois', icon: 'whois', value: n.label },
        { page: 'tls', label: 'Certificat TLS', icon: 'lock', value: n.label },
      ]
    }
    if (n.kind === 'ip') return [{ page: 'whois', label: 'Whois', icon: 'whois', value: n.id }]
    if (n.kind === 'asn') return [{ page: 'whois', label: 'Whois', icon: 'whois', value: asnValue(n.id) }]
    if (n.kind === 'prefix') return [{ page: 'whois', label: 'Whois', icon: 'whois', value: n.id.split('/')[0] }]
    return []
  })

  const asnValue = (id: string) => (/^as/i.test(id) ? id.toUpperCase() : `AS${id}`)

  /**
   * Value to extend the map from the selected node, or '' when it cannot be a starting point or already is one
   * (the map's own starting point or one of its extensions).
   */
  const remapValue = $derived.by(() => {
    const n = selected
    if (!n || !report) return ''
    // Any host name, IP or ASN can start a collection; prefixes cannot (no backend flow for them).
    if (n.kind === 'prefix') return ''
    const v = n.kind === 'asn' ? asnValue(n.id) : n.id
    return v === reportTarget(report) || (report.extensions ?? []).includes(v) ? '' : v
  })
  /** The selected node is the one the running extension of this map starts from. */
  const extendingSelected = $derived(
    !!extension && !!remapValue && extension.baseId === slot.currentId && extension.target === remapValue,
  )

  const formatValue = (key: string, value: string) => (key === 'firstSeen' ? day(value) : value)

  /* ---------- List ---------- */

  type SortKey = 'host' | 'ips' | 'cname' | 'asn' | 'sources' | 'flagged'
  const COLUMNS: { key: SortKey; label: string }[] = [
    { key: 'host', label: 'Hôte' },
    { key: 'ips', label: 'IP' },
    { key: 'cname', label: 'CNAME' },
    { key: 'asn', label: 'ASN' },
    { key: 'sources', label: 'Sources' },
    { key: 'flagged', label: 'Signalé' },
  ]

  let filter = $state('')
  let sortKey = $state<SortKey>('host')
  let sortDir = $state<1 | -1>(1)

  function sortBy(k: SortKey) {
    if (sortKey === k) sortDir = sortDir === 1 ? -1 : 1
    else {
      sortKey = k
      sortDir = k === 'flagged' || k === 'sources' ? -1 : 1
    }
  }

  const allRows = $derived(report ? hostRows(report) : [])

  const ipKey = (ip: string) =>
    ip.includes(':') ? `z${ip}` : ip.split('.').map((p) => p.padStart(3, '0')).join('.')

  const compare: Record<SortKey, (a: HostRow, b: HostRow) => number> = {
    host: (a, b) => a.host.localeCompare(b.host),
    ips: (a, b) => (a.ips.length ? 0 : 1) - (b.ips.length ? 0 : 1) || ipKey(a.ips[0] ?? '').localeCompare(ipKey(b.ips[0] ?? '')),
    cname: (a, b) => (a.cname ? 0 : 1) - (b.cname ? 0 : 1) || a.cname.localeCompare(b.cname),
    asn: (a, b) => (a.asns[0] ?? '~').localeCompare(b.asns[0] ?? '~', undefined, { numeric: true }),
    sources: (a, b) => a.sources.length - b.sources.length,
    flagged: (a, b) => Number(a.flagged) - Number(b.flagged),
  }

  const rows = $derived.by(() => {
    const q = filter.trim().toLowerCase()
    const list = q
      ? allRows.filter((r) =>
          [r.host, r.cname, ...r.ips, ...r.asns, ...r.sources.map(sourceLabel)].some((v) => v.toLowerCase().includes(q)),
        )
      : allRows
    const cmp = compare[sortKey]
    return [...list].sort((a, b) => cmp(a, b) * sortDir || a.host.localeCompare(b.host))
  })

  const ariaSort = (k: SortKey) => (sortKey === k ? (sortDir === 1 ? 'ascending' : 'descending') : undefined)

  /* ---------- Prefix list (ASN runs) ---------- */

  type PSortKey = 'prefix' | 'family' | 'firstSeen'
  const PCOLUMNS: { key: PSortKey; label: string }[] = [
    { key: 'prefix', label: 'Préfixe' },
    { key: 'family', label: 'Famille' },
    { key: 'firstSeen', label: 'Première annonce' },
  ]
  let pSortKey = $state<PSortKey | ''>('')
  let pSortDir = $state<1 | -1>(1)

  function pSortBy(k: PSortKey) {
    if (pSortKey === k) pSortDir = pSortDir === 1 ? -1 : 1
    else {
      pSortKey = k
      pSortDir = 1
    }
  }

  const listMode = $derived<'prefix' | 'host'>(report?.kind === 'asn' ? 'prefix' : 'host')
  const allPrefixes = $derived(report ? prefixRows(report) : [])
  const listTotal = $derived(listMode === 'prefix' ? allPrefixes.length : allRows.length)

  const pCompare: Record<PSortKey, (a: PrefixRow, b: PrefixRow) => number> = {
    prefix: (a, b) => ipKey(a.prefix.split('/')[0]).localeCompare(ipKey(b.prefix.split('/')[0])),
    family: (a, b) => a.family.localeCompare(b.family),
    firstSeen: (a, b) => (a.firstSeen || '~').localeCompare(b.firstSeen || '~'),
  }

  const prefixList = $derived.by(() => {
    const q = filter.trim().toLowerCase()
    const list = q ? allPrefixes.filter((p) => [p.prefix, p.family].some((v) => v.toLowerCase().includes(q))) : allPrefixes
    if (!pSortKey) return list // graph order: IPv4 first, shorter first
    const cmp = pCompare[pSortKey]
    return [...list].sort((a, b) => cmp(a, b) * pSortDir || a.prefix.localeCompare(b.prefix))
  })
  const pAriaSort = (k: PSortKey) => (pSortKey === k ? (pSortDir === 1 ? 'ascending' : 'descending') : undefined)
</script>

<div class="page">
  <header class="page-head">
    <div>
      <div class="row title-row">
        <h1>Carte OSINT</h1>
        <span class="badge ok" title="Aucune connexion vers les hôtes découverts : seules des bases publiques sont lues.">
          Mode passif
        </span>
      </div>
      <p>
        Sous-domaines, adresses IP, ASN et préfixes depuis un domaine, une IP ou un ASN, d’après des registres, journaux
        de certificats et bases publiques.
      </p>
    </div>
  </header>

  <form class="panel form osint-form" onsubmit={submit} novalidate>
    <div class="field domain">
      <label for="osint-target">Point de départ</label>
      <input
        id="osint-target"
        type="text"
        class="mono"
        bind:value={target}
        placeholder="exemple.fr, 203.0.113.5 ou AS13335"
        autocomplete="off"
        spellcheck="false"
        disabled={running}
        aria-describedby="osint-kind"
        aria-invalid={formError && !target.trim() ? 'true' : undefined}
      />
      <span id="osint-kind" class="kind-hint" aria-live="polite">
        {#if detected}
          <span class="badge info">{TARGET_KIND_LABEL[detected]}</span>
        {:else}
          <span class="muted">Domaine, adresse IP ou ASN</span>
        {/if}
      </span>
    </div>
    <fieldset class="field sources" disabled={running}>
      <legend>Sources</legend>
      <div class="row checks">
        {#each SOURCES as s (s.name)}
          {@const off = inapplicable(s.name)}
          <label class="toggle" class:off title={off ? NOT_APPLICABLE : s.hint}>
            <input type="checkbox" bind:checked={sources[s.name]} disabled={off} />
            {s.label}
          </label>
        {/each}
      </div>
    </fieldset>
    <fieldset class="field" disabled={running}>
      <legend>Profondeur</legend>
      <div class="segmented">
        <label><input type="radio" name="depth" value={1} bind:group={depth} />1 pivot</label>
        <label
          title={detected === 'asn'
            ? 'Sans effet pour un ASN'
            : detected === 'ip'
              ? 'Ajoute les sous-domaines crt.sh des premiers domaines trouvés'
              : 'Ajoute les domaines voisins trouvés par IP inverse (HackerTarget)'}
        >
          <input type="radio" name="depth" value={2} bind:group={depth} />2 pivots
        </label>
      </div>
    </fieldset>
    <label class="toggle resolve">
      <input type="checkbox" bind:checked={resolve} disabled={running} />
      Résoudre en DNS
    </label>
    <div class="row actions">
      {#if app.osint}
        <button type="submit" class="btn danger" disabled={cancelling}>
          <Icon name="stop" size={13} />
          {cancelling ? 'Annulation…' : 'Annuler'}
        </button>
      {:else}
        <button
          type="submit"
          class="btn primary"
          disabled={extension !== null}
          title={extension ? 'Extension de la carte en cours' : undefined}
        >
          <Icon name="map" size={15} />
          Cartographier
        </button>
      {/if}
    </div>
    {#if formError}
      <p class="form-error" role="alert">{formError}</p>
    {/if}
  </form>

  {#if app.osint && stage}
    <section class="panel" aria-labelledby="run-title" aria-live="polite">
      <div class="panel-head">
        <h2 id="run-title" class="row">
          <span class="mono">{app.osint.target}</span>
          <span class="badge info">{TARGET_KIND_LABEL[app.osint.kind]}</span>
        </h2>
        <span class="muted small">Étape {stage.index + 1} sur {stage.count} · {stage.label}</span>
      </div>
      <div
        class="progress"
        role="progressbar"
        aria-label="Progression de la collecte"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(stage.pct)}
      >
        <span style:width="{stage.pct}%"></span>
      </div>
      <p class="muted small stage-msg">{stage.message}</p>
    </section>
  {:else if report && counts}
    <div class="current row">
      <div class="grow row title">
        <span class="mono">{reportTarget(report)}</span>
        <span class="badge info">{TARGET_KIND_LABEL[report.kind]}</span>
        <span class="muted small">{time(report.at)}</span>
      </div>
      <div class="row exports">
        <span class="muted small">Copier :</span>
        <button type="button" class="btn small" onclick={() => copyText(toMarkdown(report), 'Rapport Markdown')}>
          <Icon name="copy" size={14} />
          Rapport Markdown
        </button>
        <button type="button" class="btn small" onclick={() => copyText(toGraphML(report), 'GraphML')}>
          <Icon name="copy" size={14} />
          GraphML
        </button>
        <button type="button" class="btn small" onclick={() => copyText(toJSON(report), 'JSON')}>
          <Icon name="copy" size={14} />
          JSON
        </button>
      </div>
    </div>

    {#if report.cancelled}
      <div class="banner warn" role="status">
        <Icon name="alert" />
        <div class="grow">
          <strong>{report.extensions?.length ? 'Collecte ou extension annulée' : 'Collecte annulée'}</strong>
          <p>Le graphe ne contient que ce qui avait été rassemblé avant l’annulation.</p>
        </div>
      </div>
    {/if}
    {#if report.limits.length}
      <div class="banner warn" role="status">
        <Icon name="alert" />
        <div class="grow">
          <strong>Plafonds atteints</strong>
          <ul class="limits">
            {#each report.limits as l, i (i)}<li>{l}</li>{/each}
          </ul>
        </div>
      </div>
    {:else if report.truncated}
      <div class="banner warn" role="status">
        <Icon name="alert" />
        <div class="grow">
          <strong>Résultat tronqué</strong>
          <p>Trop d’hôtes : les derniers par ordre alphabétique n’ont pas été résolus ni enrichis.</p>
        </div>
      </div>
    {/if}

    <div class="summary row">
      <span class="grow">
        {num(report.nodes.length)} nœud{report.nodes.length > 1 ? 's' : ''} · {num(report.edges.length)} relation{report.edges.length > 1 ? 's' : ''}
        · {num(consulted)} source{consulted > 1 ? 's' : ''} · collecte {report.cancelled ? 'annulée après' : 'terminée en'}
        {num(report.durationMs / 1000, 1)} s
        {#if report.extensions?.length}
          · <span class="extended">étendu depuis <span class="mono">{report.extensions.join(', ')}</span></span>
        {/if}
      </span>
      <span class="chips">
        {#each report.sources.filter((s) => !(s.status === 'skipped' && / \(.+\)$/.test(s.name))) as s (s.name)}
          <span class="badge {sourceCls(s)}" title={sourceTitle(s)}>{sourceLabel(s.name)} · {sourceText(s)}</span>
        {/each}
      </span>
    </div>

    {#if extension && extensionStage}
      <section class="panel extension" aria-labelledby="ext-title" aria-live="polite">
        <div class="panel-head">
          <h2 id="ext-title" class="row">
            Extension depuis
            <span class="mono">{extension.target}</span>
            <span class="badge info">{TARGET_KIND_LABEL[extension.kind]}</span>
            {#if extension.baseId !== slot.currentId}
              <span class="muted small">
                de la carte {slot.history.find((h) => h.id === extension.baseId)?.label ?? ''}
              </span>
            {/if}
          </h2>
          <span class="muted small">Étape {extensionStage.index + 1} sur {extensionStage.count} · {extensionStage.label}</span>
        </div>
        <div
          class="progress"
          role="progressbar"
          aria-label="Progression de l’extension"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={Math.round(extensionStage.pct)}
        >
          <span style:width="{extensionStage.pct}%"></span>
        </div>
        <p class="muted small stage-msg">{extensionStage.message}</p>
      </section>
    {/if}

    <div class="counters four">
      {#if report.kind === 'asn'}
        <div class="counter">
          <div class="label">Préfixes</div>
          <div class="value" style:color={counts.prefixes ? 'var(--info)' : undefined}>{num(counts.prefixes)}</div>
          <div class="sub">
            {announced(report) > counts.prefixes
              ? `sur ${num(announced(report))} annoncés par ${report.target}`
              : `annoncés par ${report.target}`}
          </div>
        </div>
        <div class="counter">
          <div class="label">IPv4</div>
          <div class="value">{num(counts.prefixes4)}</div>
          <div class="sub">préfixes IPv4</div>
        </div>
        <div class="counter">
          <div class="label">IPv6</div>
          <div class="value">{num(counts.prefixes6)}</div>
          <div class="sub">préfixes IPv6</div>
        </div>
      {:else}
      {#if report.kind === 'ip'}
        <div class="counter">
          <div class="label">Domaines hébergés</div>
          <div class="value" style:color={counts.domains ? 'var(--accent)' : undefined}>{num(counts.domains)}</div>
          <div class="sub">vus sur {report.target}</div>
        </div>
      {:else}
        <div class="counter">
          <div class="label">Sous-domaines</div>
          <div class="value">{num(counts.subdomains)}</div>
          <div class="sub">noms trouvés sous {report.domain}</div>
        </div>
      {/if}
      <div class="counter">
        <div class="label">Adresses IP</div>
        <div class="value" style:color={counts.ips ? 'var(--info)' : undefined}>{num(counts.ips)}</div>
        <div class="sub">{resolveNote(report)}</div>
      </div>
      <div class="counter">
        <div class="label">ASN</div>
        <div class="value" style:color={counts.asns ? 'var(--warning)' : undefined}>{num(counts.asns)}</div>
        <div class="sub">réseaux d’hébergement</div>
      </div>
      {/if}
      <div class="counter">
        <div class="label">Signalés</div>
        <div class="value" style:color={counts.flagged ? 'var(--error)' : undefined}>{num(counts.flagged)}</div>
        <div class="sub">cités dans des pulses OTX</div>
      </div>
    </div>

    <div class="tabs" role="tablist" aria-label="Vue">
      <button
        type="button"
        role="tab"
        id="tab-map"
        aria-controls="view-panel"
        aria-selected={ui.tab === 'map'}
        class:current={ui.tab === 'map'}
        onclick={() => (ui.tab = 'map')}
      >
        <Icon name="graph" size={15} />
        Carte
      </button>
      <button
        type="button"
        role="tab"
        id="tab-list"
        aria-controls="view-panel"
        aria-selected={ui.tab === 'list'}
        class:current={ui.tab === 'list'}
        onclick={() => (ui.tab = 'list')}
      >
        <Icon name="list" size={15} />
        Liste
        <span class="count mono">{num(listTotal)}</span>
      </button>
    </div>

    <div class="workspace">
      <div class="view" id="view-panel" role="tabpanel" aria-labelledby={ui.tab === 'map' ? 'tab-map' : 'tab-list'}>
        {#if ui.tab === 'map'}
          <div class="map-box">
            <ForceGraph
              nodes={report.nodes}
              edges={report.edges}
              selectedId={ui.selectedId}
              onselect={(id) => (ui.selectedId = id)}
            />
          </div>
        {:else if listMode === 'prefix'}
          <div class="panel list-panel">
            <div class="row list-head">
              <input
                type="text"
                class="grow"
                bind:value={filter}
                placeholder="Filtrer par préfixe ou famille"
                aria-label="Filtrer les préfixes"
                autocomplete="off"
                spellcheck="false"
              />
              <span class="muted small">{num(prefixList.length)} / {num(allPrefixes.length)}</span>
            </div>
            {#if prefixList.length}
              <div class="table-wrap">
                <table class="data">
                  <thead>
                    <tr>
                      {#each PCOLUMNS as c (c.key)}
                        <th aria-sort={pAriaSort(c.key)}>
                          <button type="button" class="sort" class:on={pSortKey === c.key} onclick={() => pSortBy(c.key)}>
                            {c.label}
                            {#if pSortKey === c.key}
                              <span class="arrow" class:up={pSortDir === 1}><Icon name="arrow-down" size={12} /></span>
                            {/if}
                          </button>
                        </th>
                      {/each}
                    </tr>
                  </thead>
                  <tbody>
                    {#each prefixList as p (p.id)}
                      <tr class:sel={p.id === ui.selectedId} onclick={() => (ui.selectedId = p.id)}>
                        <td class="mono">
                          <button type="button" class="link mono" onclick={() => (ui.selectedId = p.id)}>{p.prefix}</button>
                        </td>
                        <td>{p.family}</td>
                        <td>{p.firstSeen ? day(p.firstSeen) : '–'}</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {:else}
              <p class="muted small">
                {allPrefixes.length ? 'Aucun préfixe ne correspond au filtre.' : 'Aucun préfixe annoncé (RIPEstat non cochée ou sans réponse).'}
              </p>
            {/if}
          </div>
        {:else}
          <div class="panel list-panel">
            <div class="row list-head">
              <input
                type="text"
                class="grow"
                bind:value={filter}
                placeholder="Filtrer par hôte, IP, CNAME, ASN ou source"
                aria-label="Filtrer les hôtes"
                autocomplete="off"
                spellcheck="false"
              />
              <span class="muted small">{num(rows.length)} / {num(allRows.length)}</span>
            </div>
            {#if rows.length}
              <div class="table-wrap">
                <table class="data">
                  <thead>
                    <tr>
                      {#each COLUMNS as c (c.key)}
                        <th aria-sort={ariaSort(c.key)}>
                          <button type="button" class="sort" class:on={sortKey === c.key} onclick={() => sortBy(c.key)}>
                            {c.label}
                            {#if sortKey === c.key}
                              <span class="arrow" class:up={sortDir === 1}><Icon name="arrow-down" size={12} /></span>
                            {/if}
                          </button>
                        </th>
                      {/each}
                    </tr>
                  </thead>
                  <tbody>
                    {#each rows as r (r.id)}
                      <tr class:sel={r.id === ui.selectedId} onclick={() => (ui.selectedId = r.id)}>
                        <td class="mono">
                          <button type="button" class="link mono" onclick={() => (ui.selectedId = r.id)}>{r.host}</button>
                          {#if r.kind !== 'subdomain'}<span class="muted kind">{r.kind === 'domain' ? 'domaine' : r.kind.toUpperCase()}</span>{/if}
                        </td>
                        <td class="mono">{r.ips.join(', ') || '–'}</td>
                        <td class="mono">{r.cname || '–'}</td>
                        <td class="mono">{r.asns.join(', ') || '–'}</td>
                        <td>{r.sources.map(sourceLabel).join(', ') || '–'}</td>
                        <td>{#if r.flagged}<span class="badge err">signalé</span>{/if}</td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {:else}
              <p class="muted small">Aucun hôte ne correspond au filtre.</p>
            {/if}
          </div>
        {/if}
      </div>

      <aside class="panel facts" aria-labelledby="facts-title">
        <div class="panel-head">
          <h2 id="facts-title">Faits et sources</h2>
          {#if selected}
            <button type="button" class="icon-btn" aria-label="Fermer la fiche" onclick={() => (ui.selectedId = '')}>
              <Icon name="close" size={14} />
            </button>
          {/if}
        </div>
        {#if selected}
          <div class="node-head">
            <span class="kind-line">
              <span class="swatch" style:background={KIND_COLOR[selected.kind]}></span>
              {KIND_LABEL[selected.kind]}
              {#if selected.flagged}<span class="badge err">signalé</span>{/if}
            </span>
            <div class="node-label mono">{selected.label}</div>
          </div>

          {#if pivots.length || remapValue}
            <div class="pivots">
              {#if extendingSelected}
                <button type="button" class="btn small danger" disabled={cancellingExtension} onclick={cancelExtension}>
                  <Icon name="stop" size={13} />
                  {cancellingExtension ? 'Annulation…' : 'Annuler l’extension'}
                </button>
              {:else if remapValue}
                <button
                  type="button"
                  class="btn small primary"
                  disabled={running}
                  title={running
                    ? 'Une collecte est en cours'
                    : 'Étendre la carte depuis ce nœud, avec les options du formulaire'}
                  onclick={() => extendFrom(remapValue)}
                >
                  <Icon name="map" size={14} />
                  Cartographier depuis ce nœud
                </button>
              {/if}
              {#each pivots as p (p.page)}
                <button type="button" class="btn small" onclick={() => pivotTo(p.page, p.value)}>
                  <Icon name={p.icon} size={14} />
                  {p.label}
                </button>
              {/each}
            </div>
          {/if}

          {#if dataEntries(selected).length}
            <dl class="sheet facts-sheet">
              {#each dataEntries(selected) as d (d.key)}
                <dt>{d.label}</dt>
                <dd class:mono={!PLAIN_KEYS.has(d.key)}>{formatValue(d.key, d.value)}</dd>
              {/each}
            </dl>
          {:else}
            <p class="muted small">Aucun fait complémentaire pour ce nœud.</p>
          {/if}

          <h3 class="sub-title">Sources</h3>
          {#if selected.sources.length}
            <div class="chips">
              {#each selected.sources as s (s)}<span class="chip">{sourceLabel(s)}</span>{/each}
            </div>
          {:else}
            <p class="muted small">Déduit des autres nœuds.</p>
          {/if}

          <h3 class="sub-title">Relations <span class="muted">{num(relations.length)}</span></h3>
          {#if relations.length}
            <ul class="relations">
              {#each relations as rel (rel.key)}
                <li>
                  <button type="button" class="rel" onclick={() => (ui.selectedId = rel.node.id)}>
                    <span class="rel-kind muted">{rel.dir === 'out' ? '→' : '←'} {rel.kind}</span>
                    <span class="swatch" style:background={KIND_COLOR[rel.node.kind]}></span>
                    <span class="mono rel-label" class:flag={rel.node.flagged}>{rel.node.label}</span>
                  </button>
                </li>
              {/each}
            </ul>
          {:else}
            <p class="muted small">Aucune relation.</p>
          {/if}
        {:else}
          <p class="muted small">
            Cliquez sur un nœud de la carte ou une ligne de la liste pour afficher ses faits, ses sources et ses relations,
            puis pivoter vers l’inspecteur DNS, le whois ou le certificat TLS, ou cartographier depuis ce nœud.
          </p>
        {/if}
      </aside>
    </div>
  {:else}
    <div class="empty">
      Saisissez un domaine, une adresse IP ou un ASN, puis cartographiez. La collecte lit des bases publiques (journaux
      de certificats, DNS passif, recherche d’hôtes, préfixes annoncés) sans jamais contacter les hôtes découverts ; la
      résolution passe par 1.1.1.1.
    </div>
  {/if}

  {#if slot.history.length}
    <ReportHistory tool="osint" items={slot.history} currentId={slot.currentId} />
  {/if}
</div>

<style>
  .small {
    font-size: 12.5px;
  }
  .title-row {
    gap: 12px;
  }
  .form-error {
    flex-basis: 100%;
    font-size: 12.5px;
    color: var(--error);
  }

  fieldset {
    margin: 0;
    padding: 0;
    border: none;
  }
  fieldset legend {
    padding: 0;
    margin-bottom: 5px;
    font-size: 12.5px;
    color: var(--muted);
  }
  .form .domain {
    flex: 1 1 220px;
  }
  .field.domain > label {
    font-size: 12.5px;
    color: var(--muted);
  }
  /* The detected-kind badge hangs below the input so that the other controls stay bottom-aligned with it. */
  .osint-form {
    row-gap: 30px;
    padding-bottom: 36px;
  }
  .field.domain {
    position: relative;
  }
  .kind-hint {
    position: absolute;
    top: 100%;
    left: 0;
    display: flex;
    align-items: center;
    height: 20px;
    margin-top: 6px;
    font-size: 12px;
    white-space: nowrap;
  }
  .checks {
    gap: 14px;
    height: 34px;
  }
  .toggle.off {
    cursor: default;
    opacity: 0.45;
  }
  .limits {
    margin: 4px 0 0;
    padding-left: 18px;
    font-size: 12.5px;
  }
  .resolve {
    height: 34px;
  }
  .actions {
    margin-left: auto;
  }
  input:disabled {
    color: var(--muted);
  }
  fieldset:disabled .toggle,
  fieldset:disabled .segmented label {
    cursor: default;
    opacity: 0.7;
  }

  .progress {
    height: 6px;
    overflow: hidden;
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 3px;
  }
  .progress > span {
    display: block;
    height: 100%;
    background: var(--accent);
    transition: width 0.2s linear;
  }
  @media (prefers-reduced-motion: reduce) {
    .progress > span {
      transition: none;
    }
  }
  .stage-msg {
    margin-top: 8px;
  }

  .title {
    gap: 12px;
    white-space: nowrap;
    overflow: hidden;
  }
  .title > .mono:first-child {
    font-size: 14px;
  }
  .exports {
    gap: 6px;
  }

  .extended {
    color: var(--accent);
  }
  .summary {
    flex-wrap: wrap;
    gap: 10px 16px;
    font-size: 13px;
    color: var(--muted);
  }

  .counters.four {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }

  .tabs {
    display: flex;
    gap: 4px;
    margin-bottom: -8px;
    border-bottom: 1px solid var(--border);
  }
  .tabs button {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    height: 34px;
    padding: 0 14px;
    margin-bottom: -1px;
    font: inherit;
    color: var(--muted);
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    cursor: pointer;
  }
  .tabs button:hover {
    color: var(--text);
  }
  .tabs button.current {
    color: var(--text);
    border-bottom-color: var(--accent);
  }
  .tabs .count {
    font-size: 11.5px;
    color: var(--muted);
  }

  .workspace {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 320px;
    gap: 12px;
    align-items: start;
  }
  .map-box {
    height: 620px;
  }
  .list-head {
    margin-bottom: 10px;
  }
  .list-panel .table-wrap {
    max-height: 560px;
    overflow: auto;
  }
  table.data thead th {
    position: sticky;
    top: 0;
    background: var(--panel);
  }
  .sort {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 0;
    font: inherit;
    color: inherit;
    background: none;
    border: none;
    cursor: pointer;
  }
  .sort:hover,
  .sort.on {
    color: var(--text);
  }
  .arrow.up {
    display: inline-flex;
    transform: rotate(180deg);
  }
  tbody tr {
    cursor: pointer;
  }
  tbody tr:hover td {
    background: #1b2430;
  }
  tbody tr.sel td {
    background: #1b2734;
  }
  .link {
    padding: 0;
    color: var(--text);
    background: none;
    border: none;
    cursor: pointer;
    text-align: left;
  }
  .kind {
    margin-left: 6px;
    font-family: var(--font-ui);
    font-size: 11.5px;
  }

  .facts {
    position: sticky;
    top: 12px;
    max-height: 620px;
    overflow-y: auto;
  }
  .icon-btn {
    display: inline-flex;
    padding: 3px;
    color: var(--muted);
    background: none;
    border: none;
    border-radius: 4px;
    cursor: pointer;
  }
  .icon-btn:hover {
    color: var(--text);
  }
  .node-head {
    margin-bottom: 12px;
  }
  .kind-line {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 12.5px;
    color: var(--muted);
  }
  .swatch {
    flex: none;
    width: 9px;
    height: 9px;
    border-radius: 50%;
  }
  .node-label {
    margin-top: 4px;
    font-size: 14px;
    overflow-wrap: anywhere;
  }
  .pivots {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 14px;
  }
  .facts-sheet {
    grid-template-columns: 120px minmax(0, 1fr);
    gap: 6px 12px;
    font-size: 12.5px;
  }
  .sub-title {
    margin: 16px 0 8px;
    font-size: 13px;
  }
  .relations {
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .rel {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 5px 6px;
    font: inherit;
    font-size: 12.5px;
    color: var(--text);
    text-align: left;
    background: none;
    border: none;
    border-radius: var(--radius-sm);
    cursor: pointer;
  }
  .rel:hover {
    background: #1b2430;
  }
  .rel-kind {
    flex: none;
    width: 92px;
    font-size: 12px;
  }
  .rel-label {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .rel-label.flag {
    color: var(--error);
  }
</style>
