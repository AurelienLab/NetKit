<script lang="ts">
  import Icon from '../lib/Icon.svelte'
  import ReportHistory from '../lib/ReportHistory.svelte'
  import { api, errorMessage, openURL } from '../lib/api'
  import { app, copyText, currentReport, recordReport, takePrefill, toast } from '../lib/state.svelte'
  import { age, day, daysUntil, num, relDays, time } from '../lib/format'
  import type { WhoisKind } from '../lib/types'

  // A pivot from another tool prefills the input once, without running the query.
  let query = $state(takePrefill('whois'))
  let busy = $state(false)
  let formError = $state('')

  const slot = $derived(app.reports.whois)
  const report = $derived(currentReport('whois'))
  const expiresIn = $derived(report?.domain ? daysUntil(report.domain.expires) : null)

  const kindLabel: Record<WhoisKind, string> = { domain: 'Domaine', ip: 'Adresse IP', asn: 'ASN' }

  async function lookup(e: SubmitEvent) {
    e.preventDefault()
    if (busy) return
    const q = query.trim()
    if (!q) {
      formError = 'Indiquez un domaine, une adresse IP ou un ASN.'
      return
    }
    if (/\s|^https?:\/\//i.test(q)) {
      formError = 'Indiquez une valeur seule, sans espace ni « http:// ».'
      return
    }
    formError = ''
    busy = true
    try {
      recordReport('whois', await api.WhoisLookup(q))
    } catch (err) {
      formError = errorMessage(err)
      toast('Recherche impossible', formError, 'error')
    } finally {
      busy = false
    }
  }

  function expiryColor(days: number | null): string | undefined {
    if (days === null) return undefined
    if (days < 0) return 'var(--error)'
    if (days < 30) return 'var(--warning)'
    return 'var(--accent)'
  }
</script>

<div class="page">
  <header class="page-head">
    <div>
      <h1>Whois & RDAP</h1>
      <p>Registrar, dates et serveurs de noms d’un domaine, plage et opérateur d’une IP, ou fiche d’un ASN. Seuls les registres sont interrogés.</p>
    </div>
  </header>

  <form class="panel form" onsubmit={lookup} novalidate>
    <label class="field query">
      <span>Domaine, adresse IP ou ASN</span>
      <input
        type="text"
        class="mono"
        bind:value={query}
        placeholder="exemple.fr, 192.0.2.1 ou AS13335"
        autocomplete="off"
        spellcheck="false"
        aria-invalid={formError && !query.trim() ? 'true' : undefined}
      />
    </label>
    <div class="row actions">
      <button type="submit" class="btn primary" disabled={busy}>
        <Icon name="whois" size={15} />
        {busy ? 'Recherche…' : 'Rechercher'}
      </button>
    </div>
    {#if formError}
      <p class="form-error" role="alert">{formError}</p>
    {/if}
  </form>

  {#if busy}
    <section class="panel" aria-busy="true" aria-label="Recherche en cours">
      <span class="skeleton" style="width: 30%; height: 16px"></span>
      {#each [60, 45, 70, 40, 55] as w, i (i)}
        <div class="skel-row"><span class="skeleton" style="width: 120px"></span><span class="skeleton" style="width: {w}%"></span></div>
      {/each}
    </section>
  {:else if report}
    <div class="current row">
      <div class="grow row title">
        <span class="mono">{report.query}</span>
        <span class="badge info">{kindLabel[report.kind]}</span>
        <span class="chip">{report.source === 'rdap' ? 'RDAP' : 'WHOIS'}</span>
        {#if report.server}<span class="mono muted small server">{report.server}</span>{/if}
      </div>
      <span class="muted small">{time(report.at)}</span>
    </div>

    {#if report.warning}
      <div class="banner warn" role="status">
        <Icon name="alert" />
        <div class="grow">
          <strong>Réponse incomplète</strong>
          <p>{report.warning}</p>
        </div>
      </div>
    {/if}

    {#if report.domain}
      {@const d = report.domain}
      <div class="counters" style="grid-template-columns: repeat(4, minmax(0, 1fr))">
        <div class="counter">
          <div class="label">Expiration</div>
          <div class="value" style:color={expiryColor(expiresIn)}>
            {expiresIn === null ? '–' : expiresIn < 0 ? 'Expiré' : `${num(expiresIn)} j`}
          </div>
          <div class="sub">{d.expires ? `${day(d.expires)} · ${relDays(expiresIn)}` : 'date inconnue'}</div>
        </div>
        <div class="counter">
          <div class="label">Création</div>
          <div class="value date">{day(d.created)}</div>
          <div class="sub">{age(d.created)}</div>
        </div>
        <div class="counter">
          <div class="label">Dernière modification</div>
          <div class="value date">{day(d.updated)}</div>
          <div class="sub">{d.updated ? age(d.updated) : ''}</div>
        </div>
        <div class="counter">
          <div class="label">DNSSEC</div>
          <div class="value dnssec" style:color={d.dnssec ? 'var(--accent)' : 'var(--muted)'}>
            <Icon name="shield" size={18} />
            {d.dnssec ? 'Signé' : 'Non signé'}
          </div>
          <div class="sub">délégation {d.dnssec ? 'signée' : 'non signée'}</div>
        </div>
      </div>

      <section class="panel" aria-labelledby="sheet-title">
        <div class="panel-head"><h2 id="sheet-title">Fiche du domaine</h2></div>
        <dl class="sheet">
          <dt>Nom</dt>
          <dd class="mono">{d.name || report.query}</dd>
          {#if d.handle}
            <dt>Identifiant</dt>
            <dd class="mono">{d.handle}</dd>
          {/if}
          <dt>Registrar</dt>
          <dd>
            {d.registrar || '–'}
            {#if d.registrarUrl}
              <button type="button" class="link" onclick={() => openURL(d.registrarUrl)}>
                {d.registrarUrl}
                <Icon name="external" size={13} />
              </button>
            {/if}
          </dd>
          <dt>Titulaire</dt>
          <dd>{d.registrant || 'masqué ou non publié'}</dd>
          <dt>Créé le</dt>
          <dd>{day(d.created)}</dd>
          <dt>Modifié le</dt>
          <dd>{day(d.updated)}</dd>
          <dt>Expire le</dt>
          <dd>
            {day(d.expires)}
            {#if expiresIn !== null}<span class="rel" style:color={expiryColor(expiresIn)}>{relDays(expiresIn)}</span>{/if}
          </dd>
          <dt>Statuts</dt>
          <dd>
            {#if d.status.length}
              <div class="chips">{#each d.status as st (st)}<span class="chip mono">{st}</span>{/each}</div>
            {:else}–{/if}
          </dd>
          <dt>Serveurs de noms</dt>
          <dd>
            {#if d.nameservers.length}
              <ul class="plain mono">{#each d.nameservers as ns (ns)}<li>{ns}</li>{/each}</ul>
            {:else}–{/if}
          </dd>
        </dl>
      </section>
    {:else if report.ip}
      {@const ip = report.ip}
      <section class="panel" aria-labelledby="sheet-title">
        <div class="panel-head"><h2 id="sheet-title">Plage d’adresses</h2></div>
        <dl class="sheet">
          <dt>Plage</dt>
          <dd class="mono">{ip.start || '–'} – {ip.end || '–'}</dd>
          <dt>CIDR</dt>
          <dd class="mono">{ip.cidr || '–'}</dd>
          <dt>Nom</dt>
          <dd class="mono">{ip.name || '–'}{#if ip.handle && ip.handle !== ip.name}<span class="muted">{' · '}{ip.handle}</span>{/if}</dd>
          <dt>Organisation</dt>
          <dd>{ip.org || '–'}</dd>
          <dt>Pays</dt>
          <dd class="mono">{ip.country || '–'}</dd>
          <dt>Registre</dt>
          <dd class="mono">{ip.rir ? ip.rir.toUpperCase() : '–'}</dd>
          <dt>Contact abus</dt>
          <dd class="mono">{ip.abuse || '–'}</dd>
          <dt>ASN d’origine</dt>
          <dd class="mono">{ip.asn ? `AS${ip.asn}` : '–'}{#if ip.asnName}<span class="muted">{' · '}{ip.asnName}</span>{/if}</dd>
        </dl>
      </section>
    {:else if report.asn}
      {@const a = report.asn}
      <section class="panel" aria-labelledby="sheet-title">
        <div class="panel-head"><h2 id="sheet-title">Système autonome</h2></div>
        <dl class="sheet">
          <dt>Numéro</dt>
          <dd class="mono">AS{a.number}</dd>
          <dt>Nom</dt>
          <dd class="mono">{a.name || '–'}</dd>
          <dt>Organisation</dt>
          <dd>{a.org || '–'}</dd>
          <dt>Pays</dt>
          <dd class="mono">{a.country || '–'}</dd>
          <dt>Registre</dt>
          <dd class="mono">{a.rir ? a.rir.toUpperCase() : '–'}</dd>
        </dl>
      </section>
    {/if}

    <section class="panel">
      <details class="disclosure">
        <summary>
          <Icon name="chevron" size={15} />
          <span class="grow">Réponse brute ({report.source === 'rdap' ? 'JSON RDAP' : 'texte WHOIS'})</span>
        </summary>
        <div class="raw-actions">
          <button type="button" class="btn small" onclick={() => copyText(report.raw, 'Réponse brute')}>
            <Icon name="copy" size={14} />
            Copier
          </button>
        </div>
        <pre class="raw">{report.raw || '(vide)'}</pre>
      </details>
    </section>
  {:else}
    <div class="empty">
      Saisissez un domaine, une adresse IP (v4 ou v6) ou un numéro d’AS. NetKit interroge le registre compétent en
      RDAP, ou en WHOIS quand le registre n’a pas de serveur RDAP.
    </div>
  {/if}

  {#if slot.history.length}
    <ReportHistory tool="whois" items={slot.history} currentId={slot.currentId} />
  {/if}
</div>

<style>
  .form .query {
    flex: 1 1 320px;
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
    gap: 10px;
    font-size: 15px;
    white-space: nowrap;
    overflow: hidden;
  }
  .server {
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .skel-row {
    display: flex;
    gap: 16px;
    margin-top: 14px;
  }
  .counter .value.date {
    font-size: 16px;
    padding-top: 4px;
  }
  .dnssec {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .link {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    margin-left: 8px;
    padding: 0;
    font: inherit;
    font-size: 12.5px;
    color: var(--info);
    background: none;
    border: none;
    cursor: pointer;
  }
  .link:hover {
    text-decoration: underline;
  }
  .rel {
    margin-left: 8px;
    font-size: 12.5px;
  }
  ul.plain {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  .raw-actions {
    display: flex;
    justify-content: flex-end;
    margin-top: 10px;
  }
</style>
