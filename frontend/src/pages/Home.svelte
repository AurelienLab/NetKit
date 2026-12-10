<script lang="ts">
  import { onMount } from 'svelte'
  import Icon from '../lib/Icon.svelte'
  import StatusBadge from '../lib/StatusBadge.svelte'
  import MonitorActions from '../lib/MonitorActions.svelte'
  import { app, activeCount, navigate, type LogKind } from '../lib/state.svelte'
  import { num, since, time } from '../lib/format'
  import type { MonitorInfo, PageName } from '../lib/types'

  let now = $state(Date.now())
  onMount(() => {
    const t = setInterval(() => (now = Date.now()), 1000)
    return () => clearInterval(t)
  })

  const pageOf = (m: MonitorInfo): PageName => (m.kind === 'dnsprop' ? 'dns' : 'ping')
  const kindLabel = (k: MonitorInfo['kind']) => (k === 'dnsprop' ? 'Propagation DNS' : 'Ping')

  const catalog: { page?: PageName; title: string; desc: string; icon: string }[] = [
    {
      page: 'dns',
      title: 'Propagation DNS',
      desc: 'Suit un enregistrement sur une vingtaine de résolveurs publics jusqu’à la convergence.',
      icon: 'globe',
    },
    {
      page: 'ping',
      title: 'Ping & traceroute',
      desc: 'Latence, gigue et pertes en continu, en ICMP ou en TCP.',
      icon: 'activity',
    },
    {
      page: 'dnsinspect',
      title: 'Inspecteur DNS',
      desc: 'Tous les enregistrements d’un domaine en une passe, PTR et DNSSEC.',
      icon: 'search',
    },
    {
      page: 'whois',
      title: 'Whois & RDAP',
      desc: 'Registrar, dates et serveurs de noms d’un domaine, plage d’une IP, fiche d’un ASN.',
      icon: 'whois',
    },
    {
      page: 'tls',
      title: 'Certificat TLS',
      desc: 'Chaîne, expiration, protocole et chiffrement négociés.',
      icon: 'lock',
    },
    {
      page: 'http',
      title: 'HTTP & redirections',
      desc: 'Chaîne de redirections, en-têtes de réponse et en-têtes de sécurité.',
      icon: 'redirect',
    },
    {
      page: 'ports',
      title: 'Ports & sous-réseaux',
      desc: 'Calcul et découpage CIDR hors ligne, test de ports TCP.',
      icon: 'ports',
    },
    { title: 'Carte OSINT', desc: 'Sources passives autour d’un domaine.', icon: 'map' },
  ]

  const active = $derived(activeCount())

  const logKindLabel: Record<LogKind, string> = {
    dnsprop: 'Propagation DNS',
    ping: 'Ping',
    dnsinspect: 'Inspecteur DNS',
    whois: 'Whois & RDAP',
    tls: 'Certificat TLS',
    http: 'HTTP & redirections',
    ports: 'Test de ports',
    app: 'NetKit',
  }
</script>

<div class="page">
  <header class="page-head">
    <div>
      <h1>Accueil</h1>
      <p>
        {active === 0
          ? 'Aucune surveillance en cours.'
          : `${num(active)} surveillance${active > 1 ? 's' : ''} en cours. Elles s’arrêtent à la fermeture de la fenêtre.`}
      </p>
    </div>
  </header>

  <section aria-labelledby="mon-title">
    <div class="section-head">
      <h2 id="mon-title">Surveillances</h2>
    </div>
    {#if app.monitors.length === 0}
      <div class="empty">
        Lancez une propagation DNS ou un ping : les surveillances apparaîtront ici.
      </div>
    {:else}
      <div class="cards">
        {#each app.monitors as m (m.id)}
          <article class="card" class:dim={m.status !== 'running'}>
            <button class="card-main" onclick={() => navigate(pageOf(m), m.id)}>
              <div class="card-top">
                <span class="kind">
                  <Icon name={m.kind === 'dnsprop' ? 'globe' : 'activity'} size={15} />
                  {kindLabel(m.kind)}
                </span>
                <StatusBadge status={m.status} />
              </div>
              <div class="card-label mono">{m.label}</div>
              <div class="card-detail">{m.detail || '–'}</div>
            </button>
            <div class="card-foot">
              <span class="muted small">
                {m.status === 'running' ? `Depuis ${since(m.startedAt, now)}` : `Fin à ${time(m.updatedAt)}`}
              </span>
              <MonitorActions monitor={m} />
            </div>
          </article>
        {/each}
      </div>
    {/if}
  </section>

  <section aria-labelledby="cat-title">
    <div class="section-head">
      <h2 id="cat-title">Outils</h2>
    </div>
    <div class="catalog">
      {#each catalog as tool (tool.title)}
        {#if tool.page}
          {@const page = tool.page}
          <button class="tool" onclick={() => navigate(page)}>
            <span class="tool-icon"><Icon name={tool.icon} size={20} /></span>
            <span class="grow">
              <span class="tool-title">{tool.title}</span>
              <span class="tool-desc">{tool.desc}</span>
            </span>
            <Icon name="chevron" size={16} />
          </button>
        {:else}
          <div class="tool disabled" aria-disabled="true">
            <span class="tool-icon"><Icon name={tool.icon} size={20} /></span>
            <span class="grow">
              <span class="tool-title">{tool.title} <span class="soon">bientôt</span></span>
              <span class="tool-desc">{tool.desc}</span>
            </span>
          </div>
        {/if}
      {/each}
    </div>
  </section>

  <section class="panel" aria-labelledby="log-title">
    <div class="panel-head">
      <h2 id="log-title">Journal</h2>
      <span class="muted small">Dernières exécutions de cette session, en mémoire</span>
    </div>
    {#if app.log.length === 0}
      <p class="muted">Rien pour l’instant.</p>
    {:else}
      <div class="table-wrap">
        <table class="data">
          <thead>
            <tr><th>Heure</th><th>Outil</th><th>Cible</th><th>Résultat</th></tr>
          </thead>
          <tbody>
            {#each app.log.slice(0, 15) as e (e.id)}
              <tr>
                <td class="num" style="text-align:left">{time(e.at)}</td>
                <td>{logKindLabel[e.kind]}</td>
                <td class="mono">{e.label}</td>
                <td class="muted">{e.summary}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>
</div>

<style>
  .section-head {
    margin-bottom: 10px;
  }
  .small {
    font-size: 12.5px;
  }

  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(250px, 1fr));
    gap: 12px;
  }
  .card {
    display: flex;
    flex-direction: column;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    overflow: hidden;
  }
  .card:hover {
    border-color: #36445a;
  }
  .card-main {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 14px 14px 10px;
    font: inherit;
    color: inherit;
    text-align: left;
    background: none;
    border: none;
    cursor: pointer;
  }
  .card-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .kind {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12.5px;
    color: var(--muted);
  }
  .card-label {
    font-size: 14px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .card-detail {
    font-size: 13px;
    color: var(--muted);
  }
  .card.dim .card-label {
    color: #c9d3dd;
  }
  .card-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 14px 12px;
  }

  .catalog {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
    gap: 10px;
  }
  .tool {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 14px;
    font: inherit;
    color: var(--text);
    text-align: left;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    cursor: pointer;
  }
  button.tool:hover {
    border-color: #36445a;
    background: #19212b;
  }
  .tool > :global(.icon:last-child) {
    color: var(--muted);
  }
  .tool-icon {
    display: inline-flex;
    padding: 8px;
    border-radius: var(--radius-sm);
    background: #13332d;
    color: var(--accent);
  }
  .tool-title {
    display: block;
    font-weight: 600;
  }
  .tool-desc {
    display: block;
    margin-top: 2px;
    font-size: 12.5px;
    color: var(--muted);
  }
  .tool.disabled {
    cursor: default;
    background: transparent;
    border-style: dashed;
  }
  .tool.disabled .tool-icon {
    background: #1a222c;
    color: var(--muted);
  }
  .tool.disabled .tool-title {
    color: var(--muted);
  }
  .soon {
    margin-left: 6px;
    font-size: 11px;
    font-weight: 400;
    padding: 1px 6px;
    border: 1px solid var(--border);
    border-radius: 4px;
  }
</style>
