<script lang="ts">
  import Icon from '../lib/Icon.svelte'
  import ReportHistory from '../lib/ReportHistory.svelte'
  import { api, BROWSER_UA, errorMessage } from '../lib/api'
  import { app, copyText, currentReport, recordReport, toast, type HTTPRun } from '../lib/state.svelte'
  import { ms, num, time } from '../lib/format'
  import type { HTTPHop, HTTPMethod, HTTPOptions, SecurityHeaders } from '../lib/types'

  let url = $state('')
  let method = $state<HTTPMethod>('GET')
  let followRedirects = $state(true)
  let maxRedirects = $state(10)
  let browserUA = $state(false)
  let insecureTLS = $state(false)
  let busy = $state(false)
  let formError = $state('')

  const slot = $derived(app.reports.http)
  const report = $derived(currentReport('http'))
  const finalHop = $derived(report?.hops[report.hops.length - 1] ?? null)

  async function analyze(e: SubmitEvent) {
    e.preventDefault()
    if (busy) return
    const u = url.trim()
    if (!u) {
      formError = 'Indiquez une URL ou un nom d’hôte.'
      return
    }
    if (/\s/.test(u)) {
      formError = 'L’URL ne doit pas contenir d’espace.'
      return
    }
    if (followRedirects && !(Number.isInteger(maxRedirects) && maxRedirects >= 1 && maxRedirects <= 20)) {
      formError = 'Le nombre maximal de redirections doit être compris entre 1 et 20.'
      return
    }
    formError = ''
    busy = true
    const options: HTTPOptions = { method, followRedirects, maxRedirects, browserUA, insecureTLS }
    try {
      const r = await api.HTTPInspect(u, { ...options })
      recordReport('http', { ...r, options })
    } catch (err) {
      formError = errorMessage(err)
      toast('Analyse impossible', formError, 'error')
    } finally {
      busy = false
    }
  }

  /** Status colour: 2xx green, 3xx info, 4xx orange, 5xx red. */
  function statusCls(status: number): string {
    if (status >= 500) return 'err'
    if (status >= 400) return 'warn'
    if (status >= 300) return 'info'
    if (status >= 200) return 'ok'
    return 'neutral'
  }
  const statusColor: Record<string, string> = {
    ok: 'var(--accent)',
    info: 'var(--info)',
    warn: 'var(--warning)',
    err: 'var(--error)',
    neutral: 'var(--muted)',
  }

  function scoreColor(score: number): string {
    if (score >= 5) return 'var(--accent)'
    if (score >= 3) return 'var(--warning)'
    return 'var(--error)'
  }

  const SECURITY: { key: keyof Omit<SecurityHeaders, 'score'>; name: string; role: string }[] = [
    { key: 'hsts', name: 'Strict-Transport-Security', role: 'impose HTTPS aux visites suivantes' },
    { key: 'csp', name: 'Content-Security-Policy', role: 'limite les sources de scripts et de contenus' },
    { key: 'xFrameOptions', name: 'X-Frame-Options', role: 'empêche l’affichage dans un cadre tiers' },
    { key: 'xContentTypeOptions', name: 'X-Content-Type-Options', role: 'interdit de deviner le type de contenu' },
    { key: 'referrerPolicy', name: 'Referrer-Policy', role: 'limite l’adresse transmise aux autres sites' },
    { key: 'permissionsPolicy', name: 'Permissions-Policy', role: 'restreint caméra, micro, géolocalisation…' },
  ]

  const sortedHeaders = (hop: HTTPHop) => Object.entries(hop.headers ?? {}).sort(([a], [b]) => a.localeCompare(b))

  const host = (u: string) => {
    try {
      return new URL(u).host
    } catch {
      return u
    }
  }

  const sizeText = (n: number) =>
    n <= 0 ? '' : n < 1024 ? `${num(n)} o` : n < 1024 * 1024 ? `${num(n / 1024, 1)} Ko` : `${num(n / 1048576, 1)} Mo`

  /** Single-quoted for POSIX shells. */
  const sq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`

  /** Equivalent curl command: -I for HEAD, -L if followed, -A if browser UA, -k if insecure TLS. */
  function curlOf(r: HTTPRun): string {
    const o = r.options
    // -i shows the response headers with a GET, as the report does.
    const parts = ['curl', o.method === 'HEAD' ? '-I' : '-i']
    if (o.followRedirects) parts.push('-L', '--max-redirs', String(o.maxRedirects))
    if (o.browserUA) parts.push('-A', sq(BROWSER_UA))
    if (o.insecureTLS) parts.push('-k')
    parts.push(sq(r.url))
    return parts.join(' ')
  }

  type Notice = { cls: 'warn' | 'err'; title: string; text: string }
  const notice = $derived.by((): Notice | null => {
    if (!report) return null
    if (report.redirectLoop) {
      return {
        cls: 'warn',
        title: 'Boucle de redirection',
        text: `La chaîne revient sur une adresse déjà visitée : ${finalHop?.location || report.finalUrl}. Un navigateur afficherait une erreur.`,
      }
    }
    if (report.tooManyRedirects) {
      return {
        cls: 'warn',
        title: 'Trop de redirections',
        text: `Arrêt après ${num(report.options.maxRedirects)} redirections, la chaîne continue au-delà.`,
      }
    }
    if (report.error) {
      return {
        cls: 'err',
        title: report.hops.length ? 'La chaîne s’interrompt' : 'Aucune réponse',
        text: report.error,
      }
    }
    return null
  })

  const redirects = $derived(report ? report.hops.filter((h) => h.redirect).length : 0)
</script>

<div class="page">
  <header class="page-head">
    <div>
      <h1>HTTP & redirections</h1>
      <p>Chaîne de redirections, en-têtes de réponse et en-têtes de sécurité d’une adresse.</p>
      <p class="active-note">
        <Icon name="alert" size={14} />
        Outil actif : des connexions sont ouvertes vers la cible à votre demande.
      </p>
    </div>
  </header>

  <form class="panel form" onsubmit={analyze} novalidate>
    <label class="field url">
      <span>URL</span>
      <input
        type="text"
        class="mono"
        bind:value={url}
        placeholder="exemple.fr ou https://exemple.fr/page"
        autocomplete="off"
        spellcheck="false"
        aria-invalid={formError && !url.trim() ? 'true' : undefined}
      />
    </label>
    <div class="field">
      <span id="method-label">Méthode</span>
      <div class="segmented" role="radiogroup" aria-labelledby="method-label">
        <label><input type="radio" name="method" value="GET" bind:group={method} />GET</label>
        <label><input type="radio" name="method" value="HEAD" bind:group={method} />HEAD</label>
      </div>
    </div>
    <div class="row actions">
      <button type="submit" class="btn primary" disabled={busy}>
        <Icon name="redirect" size={15} />
        {busy ? 'Analyse…' : 'Analyser'}
      </button>
    </div>
    <div class="options">
      <span class="follow">
        <label class="toggle">
          <input type="checkbox" bind:checked={followRedirects} />
          Suivre les redirections
        </label>
        <label class="max" class:off={!followRedirects}>
          <span>max.</span>
          <input
            type="number"
            class="mono"
            min="1"
            max="20"
            bind:value={maxRedirects}
            disabled={!followRedirects}
            aria-label="Nombre maximal de redirections"
          />
        </label>
      </span>
      <label class="toggle">
        <input type="checkbox" bind:checked={browserUA} />
        Se présenter comme un navigateur
      </label>
      <label class="toggle">
        <input type="checkbox" bind:checked={insecureTLS} />
        Ignorer les erreurs TLS
      </label>
    </div>
    {#if formError}
      <p class="form-error" role="alert">{formError}</p>
    {/if}
  </form>

  {#if busy}
    <div class="counters four" aria-hidden="true">
      {#each [0, 1, 2, 3] as i (i)}
        <div class="counter"><span class="skeleton" style="width: 50%"></span><span class="skeleton big"></span></div>
      {/each}
    </div>
    <section class="panel" aria-busy="true" aria-label="Analyse en cours">
      {#each [0, 1, 2] as i (i)}
        <div class="hop skel-hop">
          <span class="skeleton" style="width: 46px; height: 22px"></span>
          <span class="skeleton" style="width: {60 - i * 12}%"></span>
        </div>
      {/each}
    </section>
  {:else if report}
    <div class="current row">
      <div class="grow row title">
        <span class="mono ellipsis" title={report.url}>{report.url}</span>
        <span class="muted small nowrap">
          {report.options.method}{report.options.browserUA ? ' · UA navigateur' : ''}{report.options.insecureTLS
            ? ' · TLS non vérifié'
            : ''} · {time(report.at)}
        </span>
      </div>
      <button class="btn small" onclick={() => copyText(curlOf(report), 'Commande curl')}>
        <Icon name="copy" size={14} />
        Copier en curl
      </button>
    </div>

    {#if notice}
      <div class="banner {notice.cls}" role="status">
        <Icon name="alert" />
        <div class="grow">
          <strong>{notice.title}</strong>
          <p>{notice.text}</p>
        </div>
      </div>
    {/if}

    <div class="counters four">
      <div class="counter">
        <div class="label">Sauts</div>
        <div class="value">{num(report.hops.length)}</div>
        <div class="sub">
          {redirects === 0 ? 'aucune redirection' : `dont ${num(redirects)} redirection${redirects > 1 ? 's' : ''}`}
        </div>
      </div>
      <div class="counter">
        <div class="label">Temps total</div>
        <div class="value">{ms(report.totalMs)}</div>
        <div class="sub">jusqu’aux en-têtes du dernier saut</div>
      </div>
      <div class="counter">
        <div class="label">Statut final</div>
        {#if finalHop}
          <div class="value" style:color={statusColor[statusCls(finalHop.status)]}>{finalHop.status}</div>
          <div class="sub">{finalHop.statusText || '–'}</div>
        {:else}
          <div class="value" style="color: var(--error)">–</div>
          <div class="sub">aucune réponse</div>
        {/if}
      </div>
      <div class="counter">
        <div class="label">Sécurité</div>
        {#if finalHop}
          <div class="value" style:color={scoreColor(report.security.score)}>
            {report.security.score}<small> / 6</small>
          </div>
          <div class="sub">en-têtes présents sur la réponse finale</div>
        {:else}
          <div class="value muted">–</div>
          <div class="sub">non évaluée</div>
        {/if}
      </div>
    </div>

    {#if report.hops.length}
      <section class="panel" aria-labelledby="hops-title">
        <div class="panel-head">
          <h2 id="hops-title">Chaîne des sauts</h2>
          {#if report.finalUrl && report.finalUrl !== report.url}
            <span class="muted small ellipsis">aboutit à <span class="mono">{host(report.finalUrl)}</span></span>
          {/if}
        </div>
        <ol class="hops">
          {#each report.hops as hop, i (i)}
            {@const cls = statusCls(hop.status)}
            <li class="hop">
              <span class="status {cls}" title={hop.statusText}>{hop.status || '–'}</span>
              <div class="hop-main grow">
                <div class="hop-url mono" title={hop.url}>
                  {#if hop.tls}<Icon name="lock" size={12} />{/if}
                  {hop.url}
                </div>
                <div class="hop-meta muted">
                  <span class="mono">{hop.ip || '–'}</span>
                  <span>{hop.protocol || '–'}</span>
                  <span>{hop.statusText || '–'}</span>
                  {#if hop.server}<span>serveur <span class="mono">{hop.server}</span></span>{/if}
                  {#if hop.contentType && !hop.redirect}<span class="mono">{hop.contentType}</span>{/if}
                  {#if sizeText(hop.contentLength) && !hop.redirect}<span>{sizeText(hop.contentLength)}</span>{/if}
                </div>
                {#if hop.title}
                  <div class="hop-title">« {hop.title} »</div>
                {/if}
              </div>
              <span class="rtt mono">{ms(hop.rttMs)}</span>
            </li>
            {#if hop.redirect && (i < report.hops.length - 1 || report.redirectLoop || report.tooManyRedirects)}
              <li class="arrow" aria-label="redirige vers">
                <Icon name="arrow-down" size={15} />
                <span class="muted">
                  {i < report.hops.length - 1 ? 'redirige vers' : report.redirectLoop ? 'revient vers' : 'continue vers'}
                </span>
                {#if i === report.hops.length - 1}
                  <span class="mono loc" class:loop={report.redirectLoop}>{hop.location}</span>
                {/if}
              </li>
            {/if}
          {/each}
        </ol>
      </section>

      <section class="panel" aria-labelledby="sec-title">
        <div class="panel-head">
          <h2 id="sec-title">En-têtes de sécurité</h2>
          <span class="muted small">lus sur la réponse finale</span>
        </div>
        <div class="table-wrap">
          <table class="data sec">
            <tbody>
              {#each SECURITY as s (s.key)}
                {@const value = report.security[s.key]}
                <tr>
                  <td class="sec-name">
                    <span class="mono">{s.name}</span>
                    <span class="muted role">{s.role}</span>
                  </td>
                  <td class="sec-state">
                    {#if value}
                      <span class="badge ok">présent</span>
                    {:else}
                      <span class="badge neutral">absent</span>
                    {/if}
                  </td>
                  <td class="mono sec-value">{value || '–'}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>

      {#if finalHop}
        <section class="panel" aria-labelledby="hdr-title">
          <div class="panel-head">
            <h2 id="hdr-title">En-têtes de la réponse finale</h2>
            <span class="muted small">{num(Object.keys(finalHop.headers ?? {}).length)} en-têtes</span>
          </div>
          {@render headerTable(finalHop)}
          {#if report.hops.length > 1}
            <div class="per-hop">
              {#each report.hops.slice(0, -1) as hop, i (i)}
                <details class="disclosure">
                  <summary>
                    <Icon name="chevron" size={15} />
                    Saut {i + 1} · <span class="status-inline" style:color={statusColor[statusCls(hop.status)]}>{hop.status}</span>
                    <span class="mono ellipsis">{hop.url}</span>
                  </summary>
                  <div class="hop-headers">{@render headerTable(hop)}</div>
                </details>
              {/each}
            </div>
          {/if}
        </section>
      {/if}
    {/if}
  {:else}
    <div class="empty">
      Saisissez une adresse puis analysez. Sans schéma, « https:// » est ajouté. Chaque saut de la chaîne est une requête
      vers le serveur concerné.
    </div>
  {/if}

  {#if slot.history.length}
    <ReportHistory tool="http" items={slot.history} currentId={slot.currentId} />
  {/if}
</div>

{#snippet headerTable(hop: HTTPHop)}
  {@const rows = sortedHeaders(hop)}
  {#if rows.length}
    <div class="table-wrap">
      <table class="data headers">
        <tbody>
          {#each rows as [k, v] (k)}
            <tr>
              <td class="mono hname">{k}</td>
              <td class="mono hval">{v}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else}
    <p class="muted small">Aucun en-tête.</p>
  {/if}
{/snippet}

<style>
  .form .url {
    flex: 3 1 260px;
  }
  .actions {
    margin-left: auto;
  }
  .options {
    flex-basis: 100%;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 24px;
    font-size: 13px;
  }
  .follow {
    display: inline-flex;
    align-items: center;
    gap: 10px;
  }
  .max {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--muted);
  }
  .max.off {
    opacity: 0.5;
  }
  .max input {
    width: 64px;
    height: 28px;
  }
  .form-error {
    flex-basis: 100%;
    font-size: 12.5px;
    color: var(--error);
  }
  .small {
    font-size: 12.5px;
  }
  .nowrap {
    white-space: nowrap;
  }
  .ellipsis {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .title {
    gap: 12px;
    font-size: 15px;
  }
  .title > .mono {
    font-size: 14px;
  }

  .counters.four {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
  .skeleton.big {
    height: 20px;
    width: 70%;
    margin-top: 10px;
  }

  .hops {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  .hop {
    display: flex;
    align-items: flex-start;
    gap: 14px;
    padding: 10px 12px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
  .skel-hop {
    align-items: center;
    margin-bottom: 10px;
  }
  .status {
    flex: none;
    min-width: 48px;
    padding: 2px 0;
    font-family: var(--font-mono);
    font-size: 13px;
    font-weight: 600;
    text-align: center;
    border: 1px solid currentColor;
    border-radius: 4px;
  }
  .status.ok {
    color: var(--accent);
  }
  .status.info {
    color: var(--info);
  }
  .status.warn {
    color: var(--warning);
  }
  .status.err {
    color: var(--error);
  }
  .status.neutral {
    color: var(--muted);
  }
  .hop-main {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .hop-url {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 13px;
    overflow-wrap: anywhere;
  }
  .hop-url > :global(.icon) {
    color: var(--accent);
  }
  .hop-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 4px 14px;
    font-size: 12.5px;
  }
  .hop-title {
    font-size: 13px;
    color: #c9d3dd;
  }
  .rtt {
    flex: none;
    padding-top: 2px;
    color: var(--muted);
  }
  .arrow {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-left: 26px;
    padding: 5px 0 5px 12px;
    font-size: 12px;
    border-left: 2px solid var(--border);
    color: var(--info);
  }
  .loc {
    overflow-wrap: anywhere;
    color: var(--text);
  }
  .loc.loop {
    color: var(--warning);
  }

  .sec td {
    vertical-align: top;
  }
  .sec-name {
    width: 38%;
  }
  .sec-name .mono {
    display: block;
  }
  .role {
    display: block;
    margin-top: 2px;
    font-size: 12px;
  }
  .sec-state {
    width: 96px;
  }
  .sec-value {
    overflow-wrap: anywhere;
    color: #c9d3dd;
  }

  .headers .hname {
    width: 30%;
    color: var(--muted);
    white-space: nowrap;
    vertical-align: top;
  }
  .headers .hval {
    overflow-wrap: anywhere;
  }
  .per-hop {
    display: flex;
    flex-direction: column;
    gap: 10px;
    margin-top: 14px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
  }
  .per-hop summary {
    min-width: 0;
  }
  .status-inline {
    font-family: var(--font-mono);
    font-weight: 600;
  }
  .hop-headers {
    margin-top: 8px;
  }
</style>
