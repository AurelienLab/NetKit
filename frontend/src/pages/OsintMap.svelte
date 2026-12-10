<script lang="ts" module>
  // View state kept across visits, so that coming back from a pivot shows the same node.
  const ui = $state({ tab: 'map' as 'map' | 'list', selectedId: '' })
</script>

<script lang="ts">
  import Icon from '../lib/Icon.svelte'
  import ForceGraph from '../lib/ForceGraph.svelte'
  import ReportHistory from '../lib/ReportHistory.svelte'
  import { app, cancelOsint, copyText, currentReport, pivotTo, startOsint, type Prefill } from '../lib/state.svelte'
  import { day, num, time } from '../lib/format'
  import {
    EDGE_LABEL,
    KIND_COLOR,
    KIND_LABEL,
    PLAIN_KEYS,
    dataEntries,
    graphCounts,
    hostRows,
    isHostKind,
    sourceLabel,
    toGraphML,
    toJSON,
    toMarkdown,
    type HostRow,
  } from '../lib/osint'
  import type { OSINTGraph, OSINTNode, OSINTSource, OSINTStage } from '../lib/types'

  /* ---------- Form ---------- */

  const SOURCES: { name: string; label: string; hint: string }[] = [
    { name: 'crtsh', label: 'crt.sh', hint: 'Journaux de transparence des certificats' },
    { name: 'otx', label: 'OTX', hint: 'DNS passif et signalements AlienVault OTX' },
    { name: 'hackertarget', label: 'HackerTarget', hint: 'Recherche d’hôtes et IP inverse (quota gratuit limité)' },
    { name: 'internetdb', label: 'InternetDB', hint: 'Ports, noms et vulnérabilités connus des IP (Shodan)' },
  ]

  let domain = $state(app.osint?.domain ?? '')
  let sources = $state<Record<string, boolean>>({ crtsh: true, otx: true, hackertarget: true, internetdb: true })
  let depth = $state(1)
  let resolve = $state(true)
  let formError = $state('')
  let cancelling = $state(false)

  const running = $derived(app.osint !== null)
  const slot = $derived(app.reports.osint)
  const report = $derived(currentReport('osint'))

  async function submit(e: SubmitEvent) {
    e.preventDefault()
    if (app.osint) {
      cancelling = true
      await cancelOsint()
      return
    }
    const d = domain.trim().toLowerCase().replace(/\.$/, '')
    if (!d) {
      formError = 'Indiquez un domaine, par exemple exemple.fr.'
      return
    }
    if (/\s|\/|:|@/.test(d) || !d.includes('.')) {
      formError = 'Indiquez un domaine seul, sans schéma, chemin ni port.'
      return
    }
    const chosen = SOURCES.map((s) => s.name).filter((n) => sources[n])
    if (!chosen.length) {
      formError = 'Cochez au moins une source.'
      return
    }
    formError = ''
    cancelling = false
    ui.selectedId = ''
    const err = await startOsint(d, { sources: chosen, depth, resolve, maxHosts: 0 })
    cancelling = false
    if (err) formError = err
  }

  /* ---------- Progress ---------- */

  const STAGES: { id: OSINTStage; label: string }[] = [
    { id: 'sources', label: 'Interrogation des sources' },
    { id: 'resolve', label: 'Résolution DNS' },
    { id: 'enrich', label: 'Enrichissement des IP' },
    { id: 'pivot', label: 'Pivot par IP inverse' },
    { id: 'done', label: 'Assemblage du graphe' },
  ]

  const stage = $derived.by(() => {
    const run = app.osint
    if (!run) return null
    const i = Math.max(0, STAGES.findIndex((s) => s.id === run.stage))
    const frac = run.total ? Math.min(1, run.done / run.total) : 0
    return {
      index: i,
      label: STAGES[i].label,
      message: run.message || 'Démarrage de la collecte…',
      pct: run.stage === 'done' ? 100 : ((i + frac) / (STAGES.length - 1)) * 100,
    }
  })

  /* ---------- Result ---------- */

  const counts = $derived(report ? graphCounts(report) : null)
  const resolveNote = (g: OSINTGraph) =>
    g.nodes.some((n) => n.sources.includes('dns')) ? 'résolues via 1.1.1.1' : 'résolution DNS non demandée'
  const consulted = $derived(report ? report.sources.filter((s) => s.status !== 'skipped').length : 0)

  const sourceCls = (s: OSINTSource) => (s.status === 'ok' ? 'ok' : s.status === 'error' ? 'err' : 'neutral')
  const sourceText = (s: OSINTSource) =>
    s.status === 'ok' ? num(s.count) : s.status === 'error' ? 'erreur' : 'ignorée'
  const sourceTitle = (s: OSINTSource) =>
    s.status === 'error' ? s.error || 'Erreur' : s.status === 'skipped' ? 'Source non cochée' : `${num(s.ms)} ms`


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
    if (n.kind === 'asn') {
      const v = /^as/i.test(n.id) ? n.id.toUpperCase() : `AS${n.id}`
      return [{ page: 'whois', label: 'Whois', icon: 'whois', value: v }]
    }
    return []
  })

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
      <p>Sous-domaines, adresses IP et ASN d’un domaine, d’après des registres, journaux de certificats et bases publiques.</p>
    </div>
  </header>

  <form class="panel form" onsubmit={submit} novalidate>
    <label class="field domain">
      <span>Domaine</span>
      <input
        type="text"
        class="mono"
        bind:value={domain}
        placeholder="exemple.fr"
        autocomplete="off"
        spellcheck="false"
        disabled={running}
        aria-invalid={formError && !domain.trim() ? 'true' : undefined}
      />
    </label>
    <fieldset class="field sources" disabled={running}>
      <legend>Sources</legend>
      <div class="row checks">
        {#each SOURCES as s (s.name)}
          <label class="toggle" title={s.hint}>
            <input type="checkbox" bind:checked={sources[s.name]} />
            {s.label}
          </label>
        {/each}
      </div>
    </fieldset>
    <fieldset class="field" disabled={running}>
      <legend>Profondeur</legend>
      <div class="segmented">
        <label><input type="radio" name="depth" value={1} bind:group={depth} />1 pivot</label>
        <label title="Ajoute les domaines voisins trouvés par IP inverse (HackerTarget)">
          <input type="radio" name="depth" value={2} bind:group={depth} />2 pivots
        </label>
      </div>
    </fieldset>
    <label class="toggle resolve">
      <input type="checkbox" bind:checked={resolve} disabled={running} />
      Résoudre en DNS
    </label>
    <div class="row actions">
      {#if running}
        <button type="submit" class="btn danger" disabled={cancelling}>
          <Icon name="stop" size={13} />
          {cancelling ? 'Annulation…' : 'Annuler'}
        </button>
      {:else}
        <button type="submit" class="btn primary">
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
          <span class="mono">{app.osint.domain}</span>
        </h2>
        <span class="muted small">Étape {stage.index + 1} sur {STAGES.length} · {stage.label}</span>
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
        <span class="mono">{report.domain}</span>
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
          <strong>Collecte annulée</strong>
          <p>Le graphe ne contient que ce qui avait été rassemblé avant l’annulation.</p>
        </div>
      </div>
    {/if}
    {#if report.truncated}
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
      </span>
      <span class="chips">
        {#each report.sources as s (s.name)}
          <span class="badge {sourceCls(s)}" title={sourceTitle(s)}>{sourceLabel(s.name)} · {sourceText(s)}</span>
        {/each}
      </span>
    </div>

    <div class="counters four">
      <div class="counter">
        <div class="label">Sous-domaines</div>
        <div class="value">{num(counts.subdomains)}</div>
        <div class="sub">noms trouvés sous {report.domain}</div>
      </div>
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
        <span class="count mono">{num(allRows.length)}</span>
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

          {#if pivots.length}
            <div class="pivots">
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
            Cliquez sur un nœud de la carte ou un hôte de la liste pour afficher ses faits, ses sources et ses relations,
            puis pivoter vers l’inspecteur DNS, le whois ou le certificat TLS.
          </p>
        {/if}
      </aside>
    </div>
  {:else}
    <div class="empty">
      Saisissez un domaine, puis cartographiez. La collecte lit des bases publiques (journaux de certificats, DNS passif,
      recherche d’hôtes) sans jamais contacter les hôtes découverts ; la résolution passe par 1.1.1.1.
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
  .checks {
    gap: 14px;
    height: 34px;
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
