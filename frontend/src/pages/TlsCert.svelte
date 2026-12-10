<script lang="ts">
  import Icon from '../lib/Icon.svelte'
  import ReportHistory from '../lib/ReportHistory.svelte'
  import { api, errorMessage } from '../lib/api'
  import { app, copyText, currentReport, recordReport, takePrefill, toast } from '../lib/state.svelte'
  import { day, ms, num, relDays, time } from '../lib/format'
  import type { TLSCert, TLSReport } from '../lib/types'

  const SOON_DAYS = 30

  // A pivot from another tool prefills the input once, without running the query.
  let host = $state(takePrefill('tls'))
  let port = $state(443)
  let serverName = $state('')
  let busy = $state(false)
  let formError = $state('')

  const slot = $derived(app.reports.tls)
  const report = $derived(currentReport('tls'))

  async function inspect(e: SubmitEvent) {
    e.preventDefault()
    if (busy) return
    const h = host.trim()
    if (!h) {
      formError = 'Indiquez un hôte : nom ou adresse IP.'
      return
    }
    if (/\s|^https?:\/\/|\//i.test(h)) {
      formError = 'Indiquez un hôte seul, sans espace, chemin ni « https:// ».'
      return
    }
    if (!(Number.isInteger(port) && port > 0 && port < 65536)) {
      formError = 'Le port doit être compris entre 1 et 65535.'
      return
    }
    formError = ''
    busy = true
    try {
      recordReport('tls', await api.TLSInspect(h, port, serverName.trim()))
    } catch (err) {
      formError = errorMessage(err)
      toast('Connexion TLS impossible', formError, 'error')
    } finally {
      busy = false
    }
  }

  type Verdict = { cls: 'ok' | 'warn' | 'err'; icon: string; title: string; text: string }

  function verdictOf(r: TLSReport): Verdict {
    if (r.expired) {
      return {
        cls: 'err',
        icon: 'alert',
        title: 'Certificat expiré',
        text: `${r.verifyError ? `${r.verifyError} · ` : ''}${relDays(r.daysLeft)}, le ${day(r.chain[0]?.notAfter ?? '')}.`,
      }
    }
    if (!r.valid) {
      const reasons = [
        r.selfSigned ? 'certificat auto-signé' : '',
        !r.hostnameMatch ? `ne couvre pas ${r.serverName}` : '',
      ].filter(Boolean)
      return {
        cls: 'err',
        icon: 'alert',
        title: 'Certificat invalide',
        text: r.verifyError || reasons.join(' · '),
      }
    }
    if (r.daysLeft < SOON_DAYS) {
      return {
        cls: 'warn',
        icon: 'alert',
        title: `Valide, expire bientôt`,
        text: `Le certificat expire ${relDays(r.daysLeft)}, le ${day(r.chain[0]?.notAfter ?? '')}. Pensez au renouvellement.`,
      }
    }
    return {
      cls: 'ok',
      icon: 'check',
      title: 'Certificat valide',
      text: `Chaîne reconnue par les racines du système, nom ${r.serverName} couvert, expire ${relDays(r.daysLeft)}.`,
    }
  }

  const verdict = $derived(report ? verdictOf(report) : null)

  function daysColor(d: number): string {
    if (d < 0) return 'var(--error)'
    if (d < SOON_DAYS) return 'var(--warning)'
    return 'var(--accent)'
  }

  function role(r: TLSReport, i: number): string {
    if (i === 0) return r.chain.length === 1 && r.selfSigned ? 'Feuille auto-signée' : 'Feuille'
    if (i === r.chain.length - 1 && r.chain[i].subject === r.chain[i].issuer) return 'Racine'
    return 'Intermédiaire'
  }

  const keyText = (c: TLSCert) =>
    c.keyAlg === 'ECDSA' ? `ECDSA P-${c.keyBits}` : c.keyBits ? `${c.keyAlg} ${num(c.keyBits)} bits` : c.keyAlg || '–'
</script>

<div class="page">
  <header class="page-head">
    <div>
      <h1>Certificat TLS</h1>
      <p>Chaîne présentée, validité et protocole négocié. Une seule connexion est ouverte vers l’hôte, à votre demande.</p>
    </div>
  </header>

  <form class="panel form" onsubmit={inspect} novalidate>
    <label class="field host">
      <span>Hôte</span>
      <input
        type="text"
        class="mono"
        bind:value={host}
        placeholder="exemple.fr ou 192.0.2.1"
        autocomplete="off"
        spellcheck="false"
        aria-invalid={formError && !host.trim() ? 'true' : undefined}
      />
    </label>
    <label class="field port">
      <span>Port</span>
      <input type="number" class="mono" min="1" max="65535" bind:value={port} />
    </label>
    <label class="field sni">
      <span>SNI (facultatif)</span>
      <input
        type="text"
        class="mono"
        bind:value={serverName}
        placeholder="par défaut, l’hôte"
        autocomplete="off"
        spellcheck="false"
      />
    </label>
    <div class="row actions">
      <button type="submit" class="btn primary" disabled={busy}>
        <Icon name="lock" size={15} />
        {busy ? 'Connexion…' : 'Inspecter'}
      </button>
    </div>
    {#if formError}
      <p class="form-error" role="alert">{formError}</p>
    {/if}
  </form>

  {#if busy}
    <div class="banner skel-banner" aria-hidden="true"><span class="skeleton" style="width: 40%"></span></div>
    <div class="counters six" aria-hidden="true">
      {#each [0, 1, 2, 3, 4, 5] as i (i)}
        <div class="counter"><span class="skeleton" style="width: 50%"></span><span class="skeleton big"></span></div>
      {/each}
    </div>
    <div class="chain" aria-busy="true" aria-label="Connexion en cours">
      {#each [0, 1, 2] as i (i)}
        <article class="panel cert">
          <span class="skeleton" style="width: 35%; height: 16px"></span>
          <span class="skeleton" style="width: 60%; margin-top: 12px"></span>
          <span class="skeleton" style="width: 50%; margin-top: 10px"></span>
        </article>
      {/each}
    </div>
  {:else if report && verdict}
    <div class="current row">
      <div class="grow row title">
        <span class="mono">{report.host}:{report.port}</span>
        {#if report.serverName && report.serverName !== report.host}
          <span class="muted small">SNI <span class="mono">{report.serverName}</span></span>
        {/if}
      </div>
      <span class="muted small">{time(report.at)}</span>
    </div>

    <div class="banner verdict {verdict.cls}" role="status">
      <Icon name={verdict.icon} />
      <div class="grow">
        <strong>{verdict.title}</strong>
        {#if verdict.text}<p>{verdict.text}</p>{/if}
      </div>
    </div>

    <div class="counters six">
      <div class="counter">
        <div class="label">Protocole</div>
        <div class="value">{report.protocol || '–'}</div>
        <div class="sub">{report.ocspStapled ? 'réponse OCSP agrafée' : 'sans agrafage OCSP'}</div>
      </div>
      <div class="counter">
        <div class="label">Chiffrement</div>
        <div class="value cipher" title={report.cipher}>{report.cipher || '–'}</div>
      </div>
      <div class="counter">
        <div class="label">ALPN</div>
        <div class="value">{report.alpn || '–'}</div>
        <div class="sub">{report.alpn ? 'négocié' : 'aucun protocole négocié'}</div>
      </div>
      <div class="counter">
        <div class="label">Jours restants</div>
        <div class="value" style:color={daysColor(report.daysLeft)}>{num(report.daysLeft)}</div>
        <div class="sub">{report.chain[0] ? `jusqu’au ${day(report.chain[0].notAfter)}` : ''}</div>
      </div>
      <div class="counter">
        <div class="label">Poignée de main</div>
        <div class="value">{ms(report.handshakeMs)}</div>
      </div>
      <div class="counter">
        <div class="label">Adresse jointe</div>
        <div class="value ipval" title={report.ip}>{report.ip || '–'}</div>
      </div>
    </div>

    <section aria-labelledby="chain-title">
      <div class="section-head row">
        <h2 id="chain-title" class="grow">Chaîne présentée</h2>
        <span class="muted small">{num(report.chain.length)} certificat{report.chain.length > 1 ? 's' : ''}, de la feuille à la racine</span>
      </div>
      <div class="chain">
        {#each report.chain as c, i (i)}
          <article class="panel cert" class:leaf={i === 0}>
            <div class="cert-head">
              <span class="chip">{role(report, i)}</span>
              <h3 class="mono grow subject">{c.subject || '–'}</h3>
              {#if c.isCA}<span class="badge info">CA</span>{/if}
              <span class="days" style:color={daysColor(c.daysLeft)}>
                {c.daysLeft < 0 ? 'expiré' : `${num(c.daysLeft)} j`}
              </span>
            </div>
            <dl class="sheet">
              <dt>Sujet</dt>
              <dd><span class="mono">{c.subject || '–'}</span>{#if c.subjectOrg}<span class="muted">{' · '}{c.subjectOrg}</span>{/if}</dd>
              <dt>Émetteur</dt>
              <dd><span class="mono">{c.issuer || '–'}</span>{#if c.issuerOrg}<span class="muted">{' · '}{c.issuerOrg}</span>{/if}</dd>
              <dt>Validité</dt>
              <dd>du {day(c.notBefore)} au {day(c.notAfter)} <span class="muted">({relDays(c.daysLeft)})</span></dd>
              <dt>Clé</dt>
              <dd class="mono">{keyText(c)}</dd>
              <dt>Signature</dt>
              <dd class="mono">{c.sigAlg || '–'}</dd>
              <dt>Numéro de série</dt>
              <dd class="mono hex">{c.serial || '–'}</dd>
              <dt>Empreinte SHA-256</dt>
              <dd class="mono hex">
                {c.sha256 || '–'}
                {#if c.sha256}
                  <button type="button" class="icon-btn" aria-label="Copier l’empreinte SHA-256" title="Copier" onclick={() => copyText(c.sha256, 'Empreinte')}>
                    <Icon name="copy" size={13} />
                  </button>
                {/if}
              </dd>
            </dl>
            {#if c.sans.length}
              <details class="disclosure sans">
                <summary>
                  <Icon name="chevron" size={15} />
                  Noms couverts (SAN) · {num(c.sans.length)}
                </summary>
                <div class="chips san-list">
                  {#each c.sans as n (n)}<span class="chip mono">{n}</span>{/each}
                </div>
              </details>
            {/if}
          </article>
          {#if i < report.chain.length - 1}
            <div class="link-arrow muted" aria-hidden="true">signé par</div>
          {/if}
        {/each}
      </div>
    </section>
  {:else}
    <div class="empty">
      Saisissez un hôte puis inspectez. Le SNI sert quand plusieurs sites partagent une adresse : par défaut, c’est
      l’hôte lui-même.
    </div>
  {/if}

  {#if slot.history.length}
    <ReportHistory tool="tls" items={slot.history} currentId={slot.currentId} />
  {/if}
</div>

<style>
  .form .host {
    flex: 3 1 220px;
  }
  .form .port input {
    width: 90px;
  }
  .form .sni {
    flex: 2 1 180px;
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
  .section-head {
    margin-bottom: 10px;
  }

  .counters.six {
    grid-template-columns: repeat(6, minmax(0, 1fr));
  }
  @media (max-width: 1180px) {
    .counters.six {
      grid-template-columns: repeat(3, minmax(0, 1fr));
    }
  }
  .counter .value.cipher,
  .counter .value.ipval {
    font-size: 14px;
    padding-top: 5px;
  }
  .skeleton.big {
    height: 20px;
    width: 70%;
    margin-top: 10px;
  }
  .skel-banner {
    border-color: var(--border);
  }

  .verdict.ok {
    border-color: #245a4d;
  }
  .verdict.ok > :global(.icon) {
    color: var(--accent);
  }
  .verdict.warn {
    border-color: #6b5225;
  }
  .verdict.warn > :global(.icon) {
    color: var(--warning);
  }
  .verdict.err {
    border-color: #6e3434;
  }
  .verdict.err > :global(.icon) {
    color: var(--error);
  }

  .chain {
    display: flex;
    flex-direction: column;
  }
  .cert {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .cert.leaf {
    border-color: #2f3d50;
  }
  .cert-head {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .subject {
    font-size: 14px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .days {
    font-family: var(--font-mono);
    font-size: 13px;
  }
  .hex {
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
  .san-list {
    margin-top: 10px;
  }
  .link-arrow {
    align-self: flex-start;
    margin: 0 0 0 28px;
    padding: 4px 0 4px 14px;
    font-size: 12px;
    border-left: 2px solid var(--border);
  }
  .chain > .cert + .cert {
    margin-top: 12px;
  }
</style>
