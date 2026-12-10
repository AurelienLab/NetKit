<script lang="ts">
  import Icon from '../lib/Icon.svelte'
  import ReportHistory from '../lib/ReportHistory.svelte'
  import { api, errorMessage } from '../lib/api'
  import { app, cancelScan, copyText, currentReport, startScan } from '../lib/state.svelte'
  import { ms, num, time } from '../lib/format'
  import type { CIDRInfo, PortResult, PortState } from '../lib/types'

  /* ---------- Subnets (offline, recomputed while typing) ---------- */

  const DEBOUNCE_MS = 150
  /** CIDRSplit returns at most 1024 subnets: 2^10. */
  const MAX_SPLIT_BITS = 10

  let cidrInput = $state('')
  let info = $state<CIDRInfo | null>(null)
  let cidrError = $state('')
  let newPrefix = $state(0)
  let subnets = $state<string[]>([])
  let splitError = $state('')

  let cidrSeq = 0
  $effect(() => {
    const input = cidrInput.trim()
    const seq = ++cidrSeq
    if (!input) {
      info = null
      cidrError = ''
      return
    }
    const t = setTimeout(async () => {
      try {
        const r = await api.CIDRInfo(input)
        if (seq !== cidrSeq) return
        info = r
        cidrError = ''
      } catch (e) {
        if (seq !== cidrSeq) return
        info = null
        cidrError = errorMessage(e)
      }
    }, DEBOUNCE_MS)
    return () => clearTimeout(t)
  })

  const bits = $derived(info ? (info.version === 4 ? 32 : 128) : 0)
  const splitChoices = $derived.by(() => {
    if (!info) return [] as number[]
    const out: number[] = []
    for (let p = info.prefix + 1; p <= Math.min(bits, info.prefix + MAX_SPLIT_BITS); p++) out.push(p)
    return out
  })

  // Drop a split choice that no longer fits the network.
  $effect(() => {
    if (newPrefix && !splitChoices.includes(newPrefix)) newPrefix = 0
  })

  let splitSeq = 0
  $effect(() => {
    const cidr = info?.cidr ?? ''
    const p = newPrefix
    const seq = ++splitSeq
    if (!cidr || !p) {
      subnets = []
      splitError = ''
      return
    }
    api.CIDRSplit(cidr, p).then(
      (list) => {
        if (seq !== splitSeq) return
        subnets = list
        splitError = ''
      },
      (e) => {
        if (seq !== splitSeq) return
        subnets = []
        splitError = errorMessage(e)
      },
    )
  })

  /** Digits grouped by three with a narrow no-break space (IPv6 counts exceed Number). */
  const bigNum = (s: string) => s.replace(/\B(?=(\d{3})+(?!\d))/g, ' ')

  const scopeCls = (scope: string) =>
    scope === 'public' ? 'info' : scope === 'privé' || scope === 'bouclage' || scope === 'lien local' ? 'ok' : 'neutral'

  /* ---------- Port test (active) ---------- */

  const TIMEOUTS = [500, 1000, 1500, 3000]

  let host = $state('')
  let portSpec = $state('courants')
  let timeoutMs = $state(1500)
  let formError = $state('')
  let openOnly = $state(false)
  let cancelling = $state(false)

  const scanning = $derived(app.scan !== null)
  const slot = $derived(app.reports.ports)
  const report = $derived(currentReport('ports'))

  async function submit(e: SubmitEvent) {
    e.preventDefault()
    if (app.scan) {
      cancelling = true
      await cancelScan()
      return
    }
    const h = host.trim()
    if (!h) {
      formError = 'Indiquez un hôte : nom ou adresse IP.'
      return
    }
    if (/\s|\/|^[a-z]+:/i.test(h) && !/^[0-9a-f:]+$/i.test(h)) {
      formError = 'Indiquez un hôte seul, sans espace, chemin ni schéma.'
      return
    }
    if (!portSpec.trim()) {
      formError = 'Indiquez des ports : « 22,80,443 », « 8000-8100 » ou « courants ».'
      return
    }
    formError = ''
    cancelling = false
    const err = await startScan(h, portSpec.trim(), timeoutMs)
    cancelling = false
    if (err) formError = err
  }

  /** Live results during a scan, the selected report otherwise. */
  const view = $derived.by(() => {
    if (app.scan) {
      const s = app.scan
      return {
        live: true,
        host: s.host,
        ip: '',
        spec: '',
        at: '',
        results: s.results,
        done: s.done,
        total: s.total,
        durationMs: 0,
        cancelled: false,
      }
    }
    if (report) return { live: false, ...report }
    return null
  })

  const counts = $derived.by(() => {
    const c: Record<PortState, number> = { open: 0, closed: 0, filtered: 0 }
    for (const r of view?.results ?? []) c[r.state]++
    return c
  })

  const rows = $derived.by(() => {
    const list = (view?.results ?? []).filter((r) => !openOnly || r.state === 'open')
    return [...list].sort((a, b) => (a.state === 'open' ? 0 : 1) - (b.state === 'open' ? 0 : 1) || a.port - b.port)
  })

  const progress = $derived(view && view.total ? Math.min(100, (view.done / view.total) * 100) : 0)

  const stateLabel: Record<PortState, { cls: string; text: string }> = {
    open: { cls: 'ok', text: 'ouvert' },
    closed: { cls: 'neutral', text: 'fermé' },
    filtered: { cls: 'warn', text: 'filtré' },
  }

  const rttText = (r: PortResult) => (r.state === 'filtered' ? 'délai dépassé' : ms(r.rttMs))
</script>

<div class="page">
  <header class="page-head">
    <div>
      <h1>Ports & sous-réseaux</h1>
      <p>Calcul et découpage CIDR hors ligne, test de ports TCP par connexion simple.</p>
      <p class="active-note">
        <Icon name="alert" size={14} />
        Outil actif : des connexions sont ouvertes vers la cible à votre demande.
      </p>
    </div>
  </header>

  <!-- Subnets: pure computation, no network -->
  <section class="panel" aria-labelledby="cidr-title">
    <div class="panel-head">
      <h2 id="cidr-title">Sous-réseaux</h2>
      <span class="muted small">calcul local, aucune connexion</span>
    </div>
    <label class="field cidr-field">
      <span>Adresse ou réseau</span>
      <input
        type="text"
        class="mono"
        bind:value={cidrInput}
        placeholder="192.168.1.10/24, 10.0.0.0 255.0.0.0 ou 2001:db8::/32"
        autocomplete="off"
        spellcheck="false"
        aria-invalid={cidrError ? 'true' : undefined}
        aria-describedby={cidrError ? 'cidr-error' : undefined}
      />
    </label>
    {#if cidrError}
      <p class="form-error" id="cidr-error" role="alert">{cidrError}</p>
    {/if}

    {#if info}
      <div class="cidr-body">
        <dl class="sheet cidr-sheet">
          <dt>Réseau</dt>
          <dd class="mono strong">
            {info.cidr}
            <button type="button" class="icon-btn" aria-label="Copier le réseau" title="Copier" onclick={() => copyText(info?.cidr ?? '', 'Réseau')}>
              <Icon name="copy" size={13} />
            </button>
          </dd>
          <dt>Adresse saisie</dt>
          <dd class="mono">{info.address}</dd>
          <dt>Masque</dt>
          <dd class="mono">{info.netmask} <span class="muted">/{info.prefix}</span></dd>
          <dt>Masque inverse</dt>
          <dd class="mono">{info.wildcard}</dd>
          {#if info.netmaskBinary}
            <dt>Masque binaire</dt>
            <dd class="mono bin">{info.netmaskBinary}</dd>
          {/if}
          {#if info.broadcast}
            <dt>Diffusion</dt>
            <dd class="mono">{info.broadcast}</dd>
          {/if}
          <dt>Première adresse</dt>
          <dd class="mono">{info.firstHost}</dd>
          <dt>Dernière adresse</dt>
          <dd class="mono">{info.lastHost}</dd>
          <dt>Adresses utilisables</dt>
          <dd class="mono">{bigNum(info.hosts)}</dd>
          <dt>Version</dt>
          <dd>IPv{info.version}{#if info.class}<span class="muted">{' · '}classe {info.class}</span>{/if}</dd>
          <dt>Portée</dt>
          <dd><span class="badge {scopeCls(info.scope)}">{info.scope || 'inconnue'}</span></dd>
        </dl>

        <div class="split">
          <div class="row split-head">
            <label class="field">
              <span>Découper en</span>
              <select bind:value={newPrefix} disabled={!splitChoices.length}>
                <option value={0}>{splitChoices.length ? 'Choisir un préfixe' : 'Non découpable'}</option>
                {#each splitChoices as p (p)}
                  <option value={p}>/{p} · {num(2 ** (p - info.prefix))} sous-réseaux</option>
                {/each}
              </select>
            </label>
            {#if subnets.length}
              <button type="button" class="btn small copy-split" onclick={() => copyText(subnets.join('\n'), 'Liste des sous-réseaux')}>
                <Icon name="copy" size={14} />
                Copier
              </button>
            {/if}
          </div>
          {#if splitError}
            <p class="form-error" role="alert">{splitError}</p>
          {:else if subnets.length}
            <ol class="subnets mono">
              {#each subnets as n (n)}<li>{n}</li>{/each}
            </ol>
          {:else}
            <p class="muted small">Choisissez un préfixe plus long pour lister les sous-réseaux (1024 au plus).</p>
          {/if}
        </div>
      </div>
    {:else if !cidrError}
      <p class="muted small hint">
        Le calcul se fait à la saisie : réseau, masque, diffusion, plage d’adresses, classe et portée.
      </p>
    {/if}
  </section>

  <!-- Port test: active -->
  <section class="ports-section" aria-labelledby="scan-title">
    <div class="section-head">
      <h2 id="scan-title">Test de ports</h2>
    </div>

    <form class="panel form" onsubmit={submit} novalidate>
      <label class="field host">
        <span>Hôte</span>
        <input
          type="text"
          class="mono"
          bind:value={host}
          placeholder="exemple.fr ou 192.0.2.1"
          autocomplete="off"
          spellcheck="false"
          disabled={scanning}
          aria-invalid={formError && !host.trim() ? 'true' : undefined}
        />
      </label>
      <div class="field spec">
        <span id="spec-label">Ports</span>
        <div class="row spec-row">
          <input
            type="text"
            class="mono grow"
            bind:value={portSpec}
            placeholder="22,80,443,8000-8100"
            autocomplete="off"
            spellcheck="false"
            disabled={scanning}
            aria-labelledby="spec-label"
          />
          <button type="button" class="btn small" disabled={scanning} onclick={() => (portSpec = 'courants')}>Courants</button>
          <button type="button" class="btn small" disabled={scanning} onclick={() => (portSpec = '1-1024')}>1-1024</button>
        </div>
      </div>
      <label class="field">
        <span>Délai par port</span>
        <select bind:value={timeoutMs} disabled={scanning}>
          {#each TIMEOUTS as t (t)}<option value={t}>{num(t)} ms</option>{/each}
        </select>
      </label>
      <div class="row actions">
        {#if scanning}
          <button type="submit" class="btn danger" disabled={cancelling}>
            <Icon name="stop" size={13} />
            {cancelling ? 'Annulation…' : 'Annuler'}
          </button>
        {:else}
          <button type="submit" class="btn primary">
            <Icon name="ports" size={15} />
            Tester
          </button>
        {/if}
      </div>
      {#if formError}
        <p class="form-error" role="alert">{formError}</p>
      {/if}
    </form>
  </section>

  {#if view}
    <div class="current row">
      <div class="grow row title">
        <span class="mono">{view.host}</span>
        {#if view.ip && view.ip !== view.host}<span class="muted small mono">{view.ip}</span>{/if}
        {#if view.spec}<span class="chip mono">{view.spec}</span>{/if}
      </div>
      <span class="muted small">
        {#if view.live}
          test en cours…
        {:else}
          {num(view.done)} port{view.done > 1 ? 's' : ''} en {ms(view.durationMs)} · {time(view.at)}
        {/if}
      </span>
    </div>

    {#if view.live || view.cancelled}
      <div class="progress-wrap">
        <div
          class="progress"
          class:stopped={view.cancelled}
          role="progressbar"
          aria-label="Progression du test"
          aria-valuemin={0}
          aria-valuemax={view.total || 0}
          aria-valuenow={view.done}
        >
          <span style:width="{progress}%"></span>
        </div>
        <span class="muted small mono">{num(view.done)} / {view.total ? num(view.total) : '…'}</span>
      </div>
    {/if}

    {#if view.cancelled}
      <div class="banner warn" role="status">
        <Icon name="alert" />
        <div class="grow">
          <strong>Test annulé</strong>
          <p>{num(view.done)} port{view.done > 1 ? 's' : ''} testé{view.done > 1 ? 's' : ''} sur {num(view.total)} avant l’annulation.</p>
        </div>
      </div>
    {/if}

    <div class="counters three">
      <div class="counter">
        <div class="label">Ouverts</div>
        <div class="value" style:color={counts.open ? 'var(--accent)' : undefined}>{num(counts.open)}</div>
        <div class="sub">connexion établie</div>
      </div>
      <div class="counter">
        <div class="label">Fermés</div>
        <div class="value">{num(counts.closed)}</div>
        <div class="sub">connexion refusée</div>
      </div>
      <div class="counter">
        <div class="label">Filtrés</div>
        <div class="value" style:color={counts.filtered ? 'var(--warning)' : undefined}>{num(counts.filtered)}</div>
        <div class="sub">sans réponse dans le délai</div>
      </div>
    </div>

    <section class="panel" aria-labelledby="results-title">
      <div class="panel-head">
        <h2 id="results-title">Résultats</h2>
        <label class="toggle small">
          <input type="checkbox" bind:checked={openOnly} />
          Ouverts seulement
        </label>
      </div>
      {#if rows.length}
        <div class="table-wrap">
          <table class="data">
            <thead>
              <tr><th>Port</th><th>État</th><th>Service</th><th class="num">Temps</th></tr>
            </thead>
            <tbody>
              {#each rows as r (r.port)}
                <tr class:open={r.state === 'open'}>
                  <td class="mono port">{r.port}</td>
                  <td><span class="badge {stateLabel[r.state].cls}">{stateLabel[r.state].text}</span></td>
                  <td class="mono">{r.service || '–'}</td>
                  <td class="num" class:muted={r.state === 'filtered'}>{rttText(r)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else}
        <p class="muted small">
          {view.live ? 'En attente des premières réponses…' : openOnly ? 'Aucun port ouvert.' : 'Aucun port testé.'}
        </p>
      {/if}
    </section>
  {:else}
    <div class="empty">
      Saisissez un hôte et des ports, puis testez. Chaque port reçoit une simple connexion TCP, refermée aussitôt :
      aucune donnée n’est envoyée.
    </div>
  {/if}

  {#if slot.history.length}
    <ReportHistory tool="ports" items={slot.history} currentId={slot.currentId} />
  {/if}
</div>

<style>
  .small {
    font-size: 12.5px;
  }
  .form-error {
    flex-basis: 100%;
    margin-top: 8px;
    font-size: 12.5px;
    color: var(--error);
  }
  .form .form-error {
    margin-top: 0;
  }
  .hint {
    margin-top: 10px;
  }
  .section-head {
    margin-bottom: 10px;
  }

  .cidr-field {
    max-width: 560px;
  }
  .cidr-body {
    display: grid;
    grid-template-columns: minmax(0, 1.2fr) minmax(0, 1fr);
    gap: 24px;
    margin-top: 16px;
  }
  @media (max-width: 1100px) {
    .cidr-body {
      grid-template-columns: minmax(0, 1fr);
    }
  }
  .cidr-sheet {
    grid-template-columns: 150px minmax(0, 1fr);
    align-content: start;
  }
  .strong {
    font-size: 13.5px;
    color: var(--accent);
  }
  .bin {
    font-size: 11.5px;
  }
  .icon-btn {
    display: inline-flex;
    margin-left: 6px;
    padding: 2px;
    color: var(--muted);
    background: none;
    border: none;
    border-radius: 4px;
    cursor: pointer;
    vertical-align: middle;
  }
  .icon-btn:hover {
    color: var(--text);
  }

  .split {
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-width: 0;
  }
  .split-head {
    align-items: flex-end;
  }
  .split-head .field {
    flex: 1;
  }
  .copy-split {
    margin-bottom: 3px;
  }
  .subnets {
    max-height: 280px;
    margin: 0;
    padding: 8px 12px 8px 44px;
    overflow: auto;
    line-height: 1.7;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
  .subnets li::marker {
    color: #5d6a79;
    font-size: 11px;
  }

  .form .host {
    flex: 2 1 200px;
  }
  .form .spec {
    flex: 3 1 300px;
  }
  .spec-row {
    gap: 6px;
  }
  .spec-row input {
    min-width: 0;
  }
  .spec-row .btn.small {
    height: 34px;
  }
  .actions {
    margin-left: auto;
  }
  input:disabled,
  select:disabled {
    color: var(--muted);
  }

  .title {
    gap: 12px;
    font-size: 15px;
    white-space: nowrap;
    overflow: hidden;
  }
  .title > .mono:first-child {
    font-size: 14px;
  }

  .progress-wrap {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .progress {
    flex: 1;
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
    transition: width 0.12s linear;
  }
  .progress.stopped > span {
    background: var(--warning);
  }
  @media (prefers-reduced-motion: reduce) {
    .progress > span {
      transition: none;
    }
  }

  .counters.three {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }

  .port {
    width: 90px;
  }
  tr.open .port {
    color: var(--accent);
    font-weight: 600;
  }
</style>
