<script lang="ts">
  import { onMount } from 'svelte'
  import Icon from './lib/Icon.svelte'
  import { app, activeCount, dismissToast, init, navigate } from './lib/state.svelte'
  import { isWails } from './lib/api'
  import { num } from './lib/format'
  import type { PageName } from './lib/types'
  import Home from './pages/Home.svelte'
  import DnsPropagation from './pages/DnsPropagation.svelte'
  import Ping from './pages/Ping.svelte'
  import DnsInspector from './pages/DnsInspector.svelte'
  import Whois from './pages/Whois.svelte'
  import TlsCert from './pages/TlsCert.svelte'
  import HttpCheck from './pages/HttpCheck.svelte'
  import Ports from './pages/Ports.svelte'
  import Settings from './pages/Settings.svelte'

  const nav: { page: PageName; label: string; icon: string }[] = [
    { page: 'home', label: 'Accueil', icon: 'home' },
    { page: 'dns', label: 'Propagation DNS', icon: 'globe' },
    { page: 'ping', label: 'Ping & traceroute', icon: 'activity' },
    { page: 'dnsinspect', label: 'Inspecteur DNS', icon: 'search' },
    { page: 'whois', label: 'Whois & RDAP', icon: 'whois' },
    { page: 'tls', label: 'Certificat TLS', icon: 'lock' },
    { page: 'http', label: 'HTTP & redirections', icon: 'redirect' },
    { page: 'ports', label: 'Ports & sous-réseaux', icon: 'ports' },
    { page: 'settings', label: 'Réglages', icon: 'settings' },
  ]

  const upcoming = [{ label: 'Carte OSINT', icon: 'map' }]

  const active = $derived(activeCount())

  let main: HTMLElement | undefined = $state()
  $effect(() => {
    // Back to top when the page changes.
    void app.page
    main?.scrollTo(0, 0)
  })

  onMount(() => {
    void init()
  })
</script>

<div class="shell">
  <aside class="sidebar">
    <div class="brand">
      <svg width="30" height="30" viewBox="0 0 32 32" aria-hidden="true">
        <rect x="1" y="1" width="30" height="30" rx="8" fill="#171E27" stroke="#263040" />
        <path d="M9 22 16 10l7 12" fill="none" stroke="#35C9A5" stroke-width="2" stroke-linejoin="round" />
        <path d="M11.5 18h9" stroke="#5AA9F5" stroke-width="2" stroke-linecap="round" />
        <circle cx="16" cy="10" r="2.6" fill="#35C9A5" />
        <circle cx="9" cy="22" r="2.6" fill="#E8EEF4" />
        <circle cx="23" cy="22" r="2.6" fill="#E8EEF4" />
      </svg>
      <div>
        <div class="brand-name">NetKit</div>
        <div class="brand-sub">Outils réseau</div>
      </div>
    </div>

    <nav aria-label="Navigation principale">
      <ul>
        {#each nav as item (item.page)}
          <li>
            <button
              class="nav-item"
              class:current={app.page === item.page}
              aria-current={app.page === item.page ? 'page' : undefined}
              onclick={() => navigate(item.page)}
            >
              <Icon name={item.icon} />
              <span class="grow">{item.label}</span>
              {#if item.page === 'settings' && app.update?.available}
                <span class="dot" title="Mise à jour disponible"></span>
              {/if}
            </button>
          </li>
        {/each}
      </ul>
    </nav>

    <div class="section-title" id="upcoming-title">Autres outils <span class="soon">bientôt</span></div>
    <ul class="upcoming" aria-labelledby="upcoming-title">
      {#each upcoming as tool (tool.label)}
        <li>
          <Icon name={tool.icon} size={16} />
          <span class="grow ellipsis">{tool.label}</span>
        </li>
      {/each}
    </ul>

    <div class="sidebar-foot">
      <button class="active-badge" class:on={active > 0} onclick={() => navigate('home')}>
        <span class="pulse" aria-hidden="true"></span>
        {active === 0
          ? 'Aucune surveillance active'
          : `${num(active)} surveillance${active > 1 ? 's' : ''} active${active > 1 ? 's' : ''}`}
      </button>
      {#if !isWails}
        <div class="mock-note">Mode démo : données simulées</div>
      {/if}
    </div>
  </aside>

  <main bind:this={main}>
    {#if app.page === 'home'}
      <Home />
    {:else if app.page === 'dns'}
      <DnsPropagation />
    {:else if app.page === 'ping'}
      <Ping />
    {:else if app.page === 'dnsinspect'}
      <DnsInspector />
    {:else if app.page === 'whois'}
      <Whois />
    {:else if app.page === 'tls'}
      <TlsCert />
    {:else if app.page === 'http'}
      <HttpCheck />
    {:else if app.page === 'ports'}
      <Ports />
    {:else}
      <Settings />
    {/if}
  </main>
</div>

<div class="toasts" role="status" aria-live="polite">
  {#each app.toasts as t (t.id)}
    <div class="toast {t.kind}">
      <div class="grow">
        <div class="toast-title">{t.title}</div>
        {#if t.body}<div class="toast-body">{t.body}</div>{/if}
      </div>
      <button class="toast-close" aria-label="Fermer la notification" onclick={() => dismissToast(t.id)}>
        <Icon name="close" size={14} />
      </button>
    </div>
  {/each}
</div>

<style>
  .shell {
    display: grid;
    grid-template-columns: 232px 1fr;
    height: 100%;
  }

  .sidebar {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 16px 12px;
    background: var(--sidebar);
    border-right: 1px solid var(--border);
    overflow-y: auto;
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 8px 18px;
  }
  .brand-name {
    font-weight: 650;
    font-size: 16px;
    letter-spacing: -0.01em;
  }
  .brand-sub {
    font-size: 12px;
    color: var(--muted);
  }

  ul {
    list-style: none;
    margin: 0;
    padding: 0;
  }

  .nav-item {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    height: 36px;
    padding: 0 10px;
    margin-bottom: 2px;
    font: inherit;
    color: var(--muted);
    background: none;
    border: none;
    border-radius: var(--radius-sm);
    cursor: pointer;
    text-align: left;
  }
  .nav-item:hover {
    color: var(--text);
    background: #18212c;
  }
  .nav-item.current {
    color: var(--text);
    background: #1b2734;
    box-shadow: inset 2px 0 0 var(--accent);
  }
  .nav-item.current :global(.icon) {
    color: var(--accent);
  }
  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--info);
  }

  .ellipsis {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .section-title {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 18px 10px 6px;
    font-size: 12px;
    font-weight: 500;
    color: var(--muted);
  }

  .upcoming li {
    display: flex;
    align-items: center;
    gap: 10px;
    height: 32px;
    padding: 0 10px;
    color: var(--muted);
    font-size: 13px;
    cursor: default;
  }
  .upcoming li :global(.icon) {
    opacity: 0.6;
  }
  .soon {
    font-size: 11px;
    padding: 1px 6px;
    border: 1px solid var(--border);
    border-radius: 4px;
    color: var(--muted);
  }

  .sidebar-foot {
    margin-top: auto;
    padding-top: 16px;
  }
  .active-badge {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 9px 10px;
    font: inherit;
    font-size: 13px;
    color: var(--muted);
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    cursor: pointer;
    text-align: left;
  }
  .active-badge.on {
    color: var(--text);
    border-color: #245a4d;
  }
  .pulse {
    flex: none;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #4a5666;
  }
  .active-badge.on .pulse {
    background: var(--accent);
  }
  .mock-note {
    margin-top: 8px;
    padding: 0 4px;
    font-size: 12px;
    color: var(--warning);
  }

  main {
    overflow-y: auto;
    min-width: 0;
  }

  .toasts {
    position: fixed;
    right: 20px;
    bottom: 20px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    width: 340px;
    z-index: 10;
  }
  .toast {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 12px 12px 12px 14px;
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-left: 3px solid var(--info);
    border-radius: var(--radius);
    box-shadow: 0 8px 24px rgb(0 0 0 / 0.35);
  }
  .toast.success {
    border-left-color: var(--accent);
  }
  .toast.warning {
    border-left-color: var(--warning);
  }
  .toast.error {
    border-left-color: var(--error);
  }
  .toast-title {
    font-weight: 600;
    font-size: 13px;
  }
  .toast-body {
    margin-top: 2px;
    font-size: 13px;
    color: var(--muted);
    overflow-wrap: anywhere;
  }
  .toast-close {
    display: inline-flex;
    padding: 3px;
    color: var(--muted);
    background: none;
    border: none;
    border-radius: 4px;
    cursor: pointer;
  }
  .toast-close:hover {
    color: var(--text);
  }
</style>
