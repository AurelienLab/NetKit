<script lang="ts">
  import { onMount } from 'svelte'
  import Icon from '../lib/Icon.svelte'
  import ReportHistory from '../lib/ReportHistory.svelte'
  import { api, errorMessage } from '../lib/api'
  import { app, copyText, currentReport, recordReport, takePrefill, toast } from '../lib/state.svelte'
  import { ms, num, time } from '../lib/format'
  import type { DNSRecord, DNSReport, DNSTypeResult, DNSTypeStatus, Resolver } from '../lib/types'

  const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'CAA', 'DMARC']
  const DEFAULT_RESOLVER = '1.1.1.1'

  // A pivot from another tool prefills the input once, without running the query.
  let domain = $state(takePrefill('dnsinspect'))
  let resolverAddr = $state(DEFAULT_RESOLVER)
  let resolvers = $state<Resolver[]>([])
  let busy = $state(false)
  let formError = $state('')

  onMount(async () => {
    try {
      resolvers = await api.DNSResolvers()
    } catch {
      /* the default resolver stays available */
    }
  })

  const slot = $derived(app.reports.dnsinspect)
  const report = $derived(currentReport('dnsinspect'))
  /** The backend reports the resolver as ip:port; the list holds bare IPs. */
  const bareAddr = (addr: string) => addr.replace(/^\[?([^\]]+)\]?:53$/, '$1')
  const resolverName = (addr: string) => resolvers.find((r) => r.addr === bareAddr(addr))?.name ?? ''

  /** Records of the queried type itself (an alias also returns its CNAME). */
  const countOf = (t: DNSTypeResult) => t.records.filter((x) => t.type === 'DMARC' || x.type === t.type).length

  const stats = $derived.by(() => {
    const s = { records: 0, ok: 0, error: 0 }
    for (const r of report?.results ?? []) {
      s.records += countOf(r)
      if (r.status === 'ok') s.ok++
      if (r.status === 'error') s.error++
    }
    return s
  })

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
    formError = ''
    return true
  }

  async function inspect(e: SubmitEvent) {
    e.preventDefault()
    if (busy || !validate()) return
    busy = true
    try {
      recordReport('dnsinspect', await api.DNSInspect(domain.trim(), resolverAddr))
    } catch (err) {
      formError = errorMessage(err)
      toast('Inspection impossible', formError, 'error')
    } finally {
      busy = false
    }
  }

  const fqdn = (s: string) => (s.endsWith('.') ? s : `${s}.`)

  /** Zone file lines `name ttl IN TYPE value`; DMARC is written as the TXT it is. */
  function zoneText(r: DNSReport): string {
    const seen = new Set<string>()
    const lines: string[] = [`; ${r.domain} via ${r.resolverAddr || DEFAULT_RESOLVER}, ${new Date(r.at).toISOString()}`]
    for (const t of r.results) {
      for (const x of t.records) {
        const type = (x.type || t.type) === 'DMARC' ? 'TXT' : x.type || t.type
        const value = type === 'MX' ? `${x.priority} ${x.value}` : x.value
        const line = `${fqdn(x.name || t.name)}\t${x.ttl}\tIN\t${type}\t${value}`
        if (!seen.has(line)) {
          seen.add(line)
          lines.push(line)
        }
      }
    }
    return lines.join('\n') + '\n'
  }

  const statusLabel: Record<DNSTypeStatus, { cls: string; text: string }> = {
    ok: { cls: 'ok', text: 'OK' },
    nodata: { cls: 'neutral', text: 'Aucun enregistrement' },
    nxdomain: { cls: 'warn', text: 'NXDOMAIN' },
    error: { cls: 'err', text: 'Erreur' },
  }

  const isAddr = (x: DNSRecord) => x.type === 'A' || x.type === 'AAAA'
</script>

<div class="page">
  <header class="page-head">
    <div>
      <h1>Inspecteur DNS</h1>
      <p>Tous les enregistrements d’un domaine en une passe, auprès d’un seul résolveur, avec PTR et DNSSEC.</p>
    </div>
  </header>

  <form class="panel form" onsubmit={inspect} novalidate>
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
    <label class="field resolver">
      <span>Résolveur</span>
      <select bind:value={resolverAddr}>
        {#if !resolvers.some((r) => r.addr === DEFAULT_RESOLVER)}
          <option value={DEFAULT_RESOLVER}>Cloudflare · 1.1.1.1</option>
        {/if}
        {#each resolvers as r (r.addr)}
          <option value={r.addr}>{r.name} · {r.addr}</option>
        {/each}
      </select>
    </label>
    <div class="row actions">
      <button type="submit" class="btn primary" disabled={busy}>
        <Icon name="search" size={15} />
        {busy ? 'Inspection…' : 'Inspecter'}
      </button>
    </div>
    {#if formError}
      <p class="form-error" role="alert">{formError}</p>
    {/if}
  </form>

  {#if busy}
    <div class="counters" style="grid-template-columns: repeat(4, minmax(0, 1fr))" aria-hidden="true">
      {#each [0, 1, 2, 3] as i (i)}
        <div class="counter"><span class="skeleton" style="width: 50%"></span><span class="skeleton big"></span></div>
      {/each}
    </div>
    <div class="types" aria-busy="true" aria-label="Inspection en cours">
      {#each TYPES.slice(0, 4) as t (t)}
        <section class="panel type-panel">
          <div class="type-head"><span class="type-name mono">{t}</span></div>
          {#each [0, 1] as i (i)}<span class="skeleton row-skel" style="width: {70 - i * 20}%"></span>{/each}
        </section>
      {/each}
    </div>
  {:else if report}
    <div class="current row">
      <div class="grow row title">
        <span class="mono">{report.domain}</span>
        <span class="muted small">via {resolverName(report.resolverAddr) || 'résolveur'} <span class="mono">{report.resolverAddr}</span> · {time(report.at)}</span>
      </div>
      <button class="btn small" onclick={() => copyText(zoneText(report), 'Format zone')}>
        <Icon name="copy" size={14} />
        Copier au format zone
      </button>
    </div>

    <div class="counters" style="grid-template-columns: repeat(4, minmax(0, 1fr))">
      <div class="counter">
        <div class="label">Enregistrements</div>
        <div class="value" style="color: var(--accent)">{num(stats.records)}</div>
        <div class="sub">{num(stats.ok)} type{stats.ok > 1 ? 's' : ''} sur {num(report.results.length)} avec réponse</div>
      </div>
      <div class="counter">
        <div class="label">En erreur</div>
        <div class="value" style:color={stats.error ? 'var(--error)' : undefined}>{num(stats.error)}</div>
        <div class="sub">délai ou erreur réseau</div>
      </div>
      <div class="counter">
        <div class="label">DNSSEC</div>
        <div class="value dnssec" style:color={report.dnssec ? 'var(--accent)' : 'var(--muted)'}>
          <Icon name="shield" size={18} />
          {report.dnssec ? 'Signé' : 'Non signé'}
        </div>
        <div class="sub">{report.dnssec ? 'clés DNSKEY publiées' : 'aucune clé DNSKEY'}</div>
      </div>
      <div class="counter">
        <div class="label">Temps total</div>
        <div class="value">{ms(report.totalMs)}</div>
        <div class="sub">requêtes en parallèle</div>
      </div>
    </div>

    <div class="types">
      {#each report.results as t (t.type)}
        <section class="panel type-panel" class:empty-type={t.status !== 'ok'} aria-labelledby="type-{t.type}">
          <div class="type-head">
            <h2 id="type-{t.type}" class="type-name mono">{t.type}</h2>
            <span class="mono muted tname">{t.name}</span>
            <span class="grow"></span>
            {#if t.status === 'ok'}
              <span class="muted small">{num(countOf(t))} enr.</span>
            {:else}
              <span class="badge {statusLabel[t.status].cls}">{statusLabel[t.status].text}</span>
            {/if}
            <span class="muted small mono">{t.status === 'error' ? '–' : ms(t.rttMs)}</span>
          </div>
          {#if t.error}
            <p class="err-text small">{t.error}</p>
          {/if}
          {#if t.records.length}
            <div class="table-wrap">
              <table class="data">
                <thead>
                  <tr>
                    <th scope="col">Nom</th>
                    <th scope="col" class="num">TTL</th>
                    {#if t.type === 'MX'}<th scope="col" class="num">Priorité</th>{/if}
                    <th scope="col">Valeur</th>
                  </tr>
                </thead>
                <tbody>
                  {#each t.records as x, i (i)}
                    <tr>
                      <td class="mono rname">{x.name}{#if x.type !== t.type && t.type !== 'DMARC'}<span class="chip rtype">{x.type}</span>{/if}</td>
                      <td class="num">{num(x.ttl)} s</td>
                      {#if t.type === 'MX'}<td class="num">{x.type === 'MX' ? num(x.priority) : ''}</td>{/if}
                      <td class="mono value-cell">
                        {x.value}
                        {#if isAddr(x)}
                          {#if report.ptr[x.value]}
                            <span class="ptr muted" title="Enregistrement PTR">PTR {report.ptr[x.value]}</span>
                          {:else}
                            <span class="ptr muted">pas de PTR</span>
                          {/if}
                        {/if}
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        </section>
      {/each}
    </div>
  {:else}
    <div class="empty">
      Saisissez un domaine puis inspectez : A, AAAA, CNAME, MX, NS, TXT, SOA, CAA et DMARC sont demandés en parallèle au
      résolveur choisi, rien n’est envoyé au domaine lui-même.
    </div>
  {/if}

  {#if slot.history.length}
    <ReportHistory tool="dnsinspect" items={slot.history} currentId={slot.currentId} />
  {/if}
</div>

<style>
  .form .domain {
    flex: 3 1 240px;
  }
  .form .resolver {
    flex: 1 1 220px;
  }
  .actions {
    margin-left: auto;
  }
  .form-error {
    flex-basis: 100%;
    font-size: 12.5px;
    color: var(--error);
  }
  .small {
    font-size: 12.5px;
  }
  .title {
    gap: 12px;
    font-size: 15px;
    white-space: nowrap;
    overflow: hidden;
  }
  .dnssec {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .skeleton.big {
    height: 20px;
    width: 70%;
    margin-top: 10px;
  }
  .row-skel {
    margin-top: 12px;
  }

  .types {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .type-panel {
    padding: 12px 16px;
  }
  .type-head {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .type-panel:not(.empty-type) .type-head {
    margin-bottom: 8px;
  }
  .type-name {
    min-width: 52px;
    font-size: 13px;
    font-weight: 600;
    color: var(--accent);
  }
  .empty-type .type-name {
    color: var(--muted);
  }
  .tname {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  td.rname {
    white-space: nowrap;
    width: 1%;
  }
  .rtype {
    margin-left: 8px;
    height: 18px;
    font-size: 11px;
  }
  td.value-cell {
    overflow-wrap: anywhere;
  }
  .ptr {
    display: block;
    font-size: 11.5px;
  }
  .err-text {
    margin-top: 6px;
    color: var(--error);
  }
</style>
