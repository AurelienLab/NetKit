<script lang="ts">
  import { onMount } from 'svelte'
  import Icon from '../lib/Icon.svelte'
  import StatusBadge from '../lib/StatusBadge.svelte'
  import MonitorActions from '../lib/MonitorActions.svelte'
  import ConvergenceChart from '../lib/ConvergenceChart.svelte'
  import { api, errorMessage } from '../lib/api'
  import { app, logEntry, monitorsOf, toast, type ConvergencePoint } from '../lib/state.svelte'
  import { num, pct, ms, time } from '../lib/format'
  import type { DNSRun, DNSState } from '../lib/types'

  const QTYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS']
  const QUERY_VIEW = '__query'

  let domain = $state('')
  let qtype = $state('A')
  let expected = $state('')
  let intervalSec = $state(30)
  let busy = $state<'' | 'monitor' | 'query'>('')
  let formError = $state('')
  let resolverCount = $state(0)

  /** Result of the last one-off pass, and whether it is the one displayed. */
  let oneShot = $state<DNSRun | null>(null)
  let showOneShot = $state(false)

  onMount(async () => {
    try {
      const cfg = await api.GetConfig()
      if (cfg.dnsIntervalSec > 0) intervalSec = cfg.dnsIntervalSec
    } catch {
      /* keep default */
    }
    try {
      resolverCount = (await api.DNSResolvers()).length
    } catch {
      /* unknown */
    }
  })

  const dnsMonitors = $derived(monitorsOf('dnsprop'))
  const monitor = $derived(dnsMonitors.find((m) => m.id === app.selectedDns))
  const run = $derived<DNSRun | null>(
    showOneShot && oneShot ? oneShot : monitor ? (app.dnsRuns[monitor.id] ?? null) : null,
  )
  const history = $derived<ConvergencePoint[]>(
    showOneShot && oneShot
      ? [{ at: oneShot.at, upToDate: oneShot.upToDate, total: oneShot.total }]
      : monitor
        ? (app.dnsHistory[monitor.id] ?? [])
        : [],
  )

  const counts = $derived.by(() => {
    const c: Record<DNSState, number> = { match: 0, mismatch: 0, nodata: 0, error: 0 }
    for (const r of run?.results ?? []) c[r.state]++
    return c
  })

  const selectorValue = $derived(showOneShot && oneShot ? QUERY_VIEW : app.selectedDns)
  function onSelect(e: Event) {
    const v = (e.currentTarget as HTMLSelectElement).value
    if (v === QUERY_VIEW) {
      showOneShot = true
    } else {
      showOneShot = false
      app.selectedDns = v
    }
  }

  function validate(): boolean {
    const d = domain.trim()
    if (!d) {
      formError = 'Indiquez un domaine.'
      return false
    }
    if (/\s|^https?:\/\//i.test(d)) {
      formError = 'Indiquez un nom de domaine seul, sans espace ni « http:// ».'
      return false
    }
    if (!(intervalSec >= 5)) {
      formError = 'L’intervalle doit être d’au moins 5 secondes.'
      return false
    }
    formError = ''
    return true
  }

  async function startMonitor(e: SubmitEvent) {
    e.preventDefault()
    if (busy || !validate()) return
    busy = 'monitor'
    try {
      const info = await api.DNSStartMonitor(domain.trim(), qtype, expected.trim(), Math.round(intervalSec))
      // Make sure the new monitor is known even if monitors:changed arrives later.
      if (!app.monitors.some((m) => m.id === info.id)) app.monitors.push(info)
      app.selectedDns = info.id
      showOneShot = false
      logEntry('dnsprop', info.label, 'Surveillance démarrée')
    } catch (err) {
      formError = errorMessage(err)
    } finally {
      busy = ''
    }
  }

  async function queryOnce() {
    if (busy || !validate()) return
    busy = 'query'
    try {
      oneShot = await api.DNSQuery(domain.trim(), qtype, expected.trim())
      showOneShot = true
      logEntry(
        'dnsprop',
        `${oneShot.domain} ${oneShot.type}`,
        `Passe ponctuelle : ${oneShot.upToDate} / ${oneShot.total} à jour`,
      )
    } catch (err) {
      formError = errorMessage(err)
      toast('Requête impossible', errorMessage(err), 'error')
    } finally {
      busy = ''
    }
  }

  const stateLabel: Record<DNSState, { cls: string; text: string }> = {
    match: { cls: 'ok', text: 'À jour' },
    mismatch: { cls: 'warn', text: 'Différent' },
    nodata: { cls: 'neutral', text: 'Sans réponse' },
    error: { cls: 'err', text: 'Erreur' },
  }
</script>

<div class="page">
  <header class="page-head">
    <div>
      <h1>Propagation DNS</h1>
      <p>
        Interroge {resolverCount ? num(resolverCount) : 'une vingtaine de'} résolveurs publics jusqu’à ce qu’ils
        renvoient tous la même réponse.
      </p>
    </div>
  </header>

  <form class="panel form" onsubmit={startMonitor} novalidate>
    <label class="field domain">
      <span>Domaine</span>
      <input
        type="text"
        class="mono"
        bind:value={domain}
        placeholder="exemple.fr"
        autocomplete="off"
        spellcheck="false"
        aria-invalid={formError && !domain.trim() ? 'true' : undefined}
      />
    </label>
    <label class="field">
      <span>Type</span>
      <select bind:value={qtype}>
        {#each QTYPES as t (t)}<option value={t}>{t}</option>{/each}
      </select>
    </label>
    <label class="field expected">
      <span>Valeur attendue (facultatif)</span>
      <input
        type="text"
        class="mono"
        bind:value={expected}
        placeholder="ex. 203.0.113.10"
        autocomplete="off"
        spellcheck="false"
      />
    </label>
    <label class="field interval">
      <span>Intervalle (s)</span>
      <input type="number" class="mono" min="5" step="5" bind:value={intervalSec} />
    </label>
    <div class="row actions">
      <button type="button" class="btn" disabled={!!busy} onclick={queryOnce}>
        <Icon name="refresh" size={15} />
        {busy === 'query' ? 'Requête…' : 'Une passe'}
      </button>
      <button type="submit" class="btn primary" disabled={!!busy}>
        <Icon name="play" size={13} />
        {busy === 'monitor' ? 'Démarrage…' : 'Surveiller'}
      </button>
    </div>
    {#if formError}
      <p class="form-error" role="alert">{formError}</p>
    {:else}
      <p class="hint muted">
        Sans valeur attendue, un résolveur est « à jour » s’il renvoie la réponse majoritaire. Entrée lance la
        surveillance.
      </p>
    {/if}
  </form>

  {#if dnsMonitors.length + (oneShot ? 1 : 0) > 1 || monitor || showOneShot}
    <div class="current row">
      {#if dnsMonitors.length + (oneShot ? 1 : 0) > 1}
        <label class="row selector">
          <span class="muted">Affiché</span>
          <select value={selectorValue} onchange={onSelect}>
            {#each dnsMonitors as m (m.id)}
              <option value={m.id}>{m.label} · {m.detail || m.status}</option>
            {/each}
            {#if oneShot}
              <option value={QUERY_VIEW}>Passe ponctuelle · {oneShot.domain} {oneShot.type}</option>
            {/if}
          </select>
        </label>
      {/if}
      <div class="grow row title">
        {#if showOneShot && oneShot}
          {#if dnsMonitors.length + 1 <= 1}<span class="mono">{oneShot.domain} {oneShot.type}</span>{/if}
          <span class="badge neutral">Passe ponctuelle</span>
        {:else if monitor}
          {#if dnsMonitors.length + (oneShot ? 1 : 0) <= 1}<span class="mono">{monitor.label}</span>{/if}
          <StatusBadge status={monitor.status} />
        {/if}
      </div>
      {#if !showOneShot && monitor}
        <MonitorActions {monitor} />
      {/if}
    </div>
  {/if}

  {#if run}
    <div class="counters" style="grid-template-columns: repeat(4, minmax(0, 1fr))">
      <div class="counter">
        <div class="label">Résolveurs à jour</div>
        <div class="value" style="color: var(--accent)">
          {num(run.upToDate)} <small>/ {num(run.total)}</small>
        </div>
        <div class="sub">{pct(run.total ? (run.upToDate / run.total) * 100 : 0)}</div>
      </div>
      <div class="counter">
        <div class="label">Pas encore à jour</div>
        <div class="value" style:color={counts.mismatch + counts.nodata ? 'var(--warning)' : undefined}>
          {num(counts.mismatch + counts.nodata)}
        </div>
        <div class="sub">{num(counts.mismatch)} différent{counts.mismatch > 1 ? 's' : ''}, {num(counts.nodata)} sans réponse</div>
      </div>
      <div class="counter">
        <div class="label">En erreur</div>
        <div class="value" style:color={counts.error ? 'var(--error)' : undefined}>{num(counts.error)}</div>
        <div class="sub">délai ou refus, ignorés pour la convergence</div>
      </div>
      <div class="counter">
        <div class="label">Passes</div>
        <div class="value">{num(history.length || 1)}</div>
        <div class="sub">dernière à {time(run.at)}</div>
      </div>
    </div>

    {#if run.converged}
      <div class="banner info" role="status">
        <Icon name="check" />
        <div class="grow">
          <strong>Propagation terminée</strong>
          <p>Tous les résolveurs joignables renvoient {run.expected ? 'la valeur attendue' : 'la même réponse'}.</p>
        </div>
      </div>
    {/if}

    <div class="split">
      <section class="panel table-panel" aria-labelledby="res-title">
        <div class="panel-head">
          <h2 id="res-title">Résolveurs</h2>
          {#if run.expected}
            <span class="muted small">Attendu : <span class="mono">{run.expected}</span></span>
          {/if}
        </div>
        <div class="table-wrap">
          <table class="data">
            <thead>
              <tr>
                <th scope="col">Résolveur</th>
                <th scope="col">Pays</th>
                <th scope="col">État</th>
                <th scope="col">Réponse</th>
                <th scope="col" class="num">TTL</th>
                <th scope="col" class="num">Temps</th>
              </tr>
            </thead>
            <tbody>
              {#each run.results as r (r.resolver.addr)}
                <tr>
                  <td class="name">
                    <span class="rname">{r.resolver.name}</span>
                    <span class="mono muted raddr">{r.resolver.addr}</span>
                  </td>
                  <td class="muted country">{r.resolver.country}</td>
                  <td><span class="badge {stateLabel[r.state].cls}">{stateLabel[r.state].text}</span></td>
                  <td class="mono answer" title={r.error || r.answers.join('\n')}>
                    {#if r.error}
                      <span class="err-text">{r.error}</span>
                    {:else if r.answers.length}
                      {r.answers[0]}{#if r.answers.length > 1}<span class="muted"> +{r.answers.length - 1}</span>{/if}
                    {:else}
                      <span class="muted">–</span>
                    {/if}
                  </td>
                  <td class="num">{r.state === 'error' || r.state === 'nodata' ? '–' : `${num(r.ttl)} s`}</td>
                  <td class="num">{r.state === 'error' ? '–' : ms(r.rttMs)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>

      <section class="panel" aria-labelledby="conv-title">
        <div class="panel-head">
          <h2 id="conv-title">Convergence</h2>
          <span class="muted small">part des résolveurs à jour, par passe</span>
        </div>
        <ConvergenceChart points={history} />
      </section>
    </div>
  {:else if monitor}
    <div class="empty">Première passe en cours…</div>
  {:else}
    <div class="empty">
      Saisissez un domaine puis lancez une passe ponctuelle ou une surveillance. La surveillance relance une passe à
      chaque intervalle et s’arrête d’elle-même à la convergence, avec une notification.
    </div>
  {/if}
</div>

<style>
  .form .domain {
    flex: 2 1 200px;
  }
  .form .expected {
    flex: 2 1 180px;
  }
  .form .interval input {
    width: 96px;
  }
  .actions {
    margin-left: auto;
  }
  .hint,
  .form-error {
    flex-basis: 100%;
    font-size: 12.5px;
  }
  .form-error {
    color: var(--error);
  }
  .small {
    font-size: 12.5px;
  }

  .current {
    flex-wrap: nowrap;
  }
  .selector {
    flex: 0 1 auto;
    min-width: 0;
  }
  .selector select {
    width: 100%;
    min-width: 0;
  }
  .selector select {
    max-width: 280px;
  }
  .current :global(.badge) {
    flex: none;
  }
  .title {
    gap: 10px;
    font-size: 15px;
    white-space: nowrap;
    overflow: hidden;
  }

  .split {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 16px;
  }
  @media (min-width: 1360px) {
    .split {
      grid-template-columns: minmax(0, 1fr) 360px;
      align-items: start;
    }
  }

  .table-panel {
    padding-bottom: 6px;
  }
  td.name,
  td.country {
    white-space: nowrap;
  }
  .rname {
    display: block;
  }
  .raddr {
    display: block;
    font-size: 11.5px;
  }
  td.answer {
    max-width: 240px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .err-text {
    color: var(--error);
  }
</style>
