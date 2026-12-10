<script lang="ts">
  import { onMount } from 'svelte'
  import Icon from '../lib/Icon.svelte'
  import StatusBadge from '../lib/StatusBadge.svelte'
  import MonitorActions from '../lib/MonitorActions.svelte'
  import LatencyChart from '../lib/LatencyChart.svelte'
  import { api, errorMessage } from '../lib/api'
  import { app, logEntry, monitorsOf, MAX_PACKETS } from '../lib/state.svelte'
  import { ms, num, pct } from '../lib/format'
  import type { PingProto } from '../lib/types'

  let target = $state('')
  let proto = $state<PingProto>('icmp')
  let port = $state(443)
  let intervalMs = $state(1000)
  let busy = $state(false)
  let formError = $state('')
  /** Set when ICMP start failed for lack of privileges. */
  let icmpBlocked = $state(false)

  onMount(async () => {
    try {
      const cfg = await api.GetConfig()
      if (cfg.pingIntervalMs > 0) intervalMs = cfg.pingIntervalMs
    } catch {
      /* keep default */
    }
  })

  const pingMonitors = $derived(monitorsOf('ping'))
  const monitor = $derived(pingMonitors.find((m) => m.id === app.selectedPing))
  const stats = $derived(monitor ? app.pingStats[monitor.id] : undefined)
  const packets = $derived(monitor ? (app.pingPackets[monitor.id] ?? []) : [])

  function validate(): boolean {
    const t = target.trim()
    if (!t) {
      formError = 'Indiquez une cible : nom d’hôte ou adresse IP.'
      return false
    }
    if (/\s|^https?:\/\//i.test(t)) {
      formError = 'Indiquez un hôte seul, sans espace ni « http:// ».'
      return false
    }
    if (proto === 'tcp' && !(Number.isInteger(port) && port > 0 && port < 65536)) {
      formError = 'Le port doit être compris entre 1 et 65535.'
      return false
    }
    if (!(intervalMs >= 200)) {
      formError = 'L’intervalle doit être d’au moins 200 ms.'
      return false
    }
    formError = ''
    return true
  }

  async function start(e?: SubmitEvent) {
    e?.preventDefault()
    if (busy || !validate()) return
    busy = true
    try {
      const info = await api.PingStart(target.trim(), Math.round(intervalMs), proto, proto === 'tcp' ? port : 0)
      if (!app.monitors.some((m) => m.id === info.id)) app.monitors.push(info)
      app.selectedPing = info.id
      icmpBlocked = false
      logEntry('ping', info.label, 'Ping démarré')
    } catch (err) {
      const msg = errorMessage(err)
      if (proto === 'icmp' && msg.trim().toLowerCase().startsWith('privilèges')) {
        icmpBlocked = true
        formError = ''
      } else {
        formError = msg
      }
    } finally {
      busy = false
    }
  }

  function switchToTcp() {
    proto = 'tcp'
    if (!port) port = 443
    icmpBlocked = false
    void start()
  }
</script>

<div class="page">
  <header class="page-head">
    <div>
      <h1>Ping & traceroute</h1>
      <p>Latence, gigue et pertes en continu. Notification après 5 paquets perdus d’affilée, puis au retour.</p>
    </div>
  </header>

  <form class="panel form" onsubmit={start} novalidate>
    <label class="field target">
      <span>Cible</span>
      <input
        type="text"
        class="mono"
        bind:value={target}
        placeholder="exemple.fr ou 192.0.2.1"
        autocomplete="off"
        spellcheck="false"
        aria-invalid={formError && !target.trim() ? 'true' : undefined}
      />
    </label>
    <div class="field">
      <span id="proto-label">Protocole</span>
      <div class="segmented" role="radiogroup" aria-labelledby="proto-label">
        <label><input type="radio" name="proto" value="icmp" bind:group={proto} />ICMP</label>
        <label><input type="radio" name="proto" value="tcp" bind:group={proto} />TCP</label>
      </div>
    </div>
    {#if proto === 'tcp'}
      <label class="field port">
        <span>Port</span>
        <input type="number" class="mono" min="1" max="65535" bind:value={port} />
      </label>
    {/if}
    <label class="field interval">
      <span>Intervalle (ms)</span>
      <input type="number" class="mono" min="200" step="100" bind:value={intervalMs} />
    </label>
    <div class="row actions">
      <button type="submit" class="btn primary" disabled={busy}>
        <Icon name="play" size={13} />
        {busy ? 'Démarrage…' : 'Démarrer'}
      </button>
    </div>
    {#if formError}
      <p class="form-error" role="alert">{formError}</p>
    {/if}
  </form>

  {#if icmpBlocked}
    <div class="banner warn" role="alert">
      <Icon name="alert" />
      <div class="grow">
        <strong>ICMP indisponible, passer en TCP</strong>
        <p>
          Le système refuse l’envoi de paquets ICMP sans privilèges. Le mode TCP mesure le temps d’ouverture d’une
          connexion sur un port (443 par défaut).
        </p>
      </div>
      <button class="btn" onclick={switchToTcp}>Passer en TCP</button>
    </div>
  {/if}

  {#if monitor}
    <div class="current row">
      {#if pingMonitors.length > 1}
        <label class="row selector">
          <span class="muted">Affiché</span>
          <select bind:value={app.selectedPing}>
            {#each pingMonitors as m (m.id)}
              <option value={m.id}>{m.label} · {m.detail || m.status}</option>
            {/each}
          </select>
        </label>
      {/if}
      <div class="grow row title">
        {#if pingMonitors.length <= 1}<span class="mono">{monitor.label}</span>{/if}
        <StatusBadge status={monitor.status} />
        {#if stats?.ip && stats.ip !== stats.target}<span class="mono muted">{stats.ip}</span>{/if}
      </div>
      <MonitorActions {monitor} />
    </div>

    {#if stats && stats.consecutiveLost >= 5}
      <div class="banner err" role="alert">
        <Icon name="alert" />
        <div class="grow">
          <strong>{stats.target} ne répond plus</strong>
          <p>{num(stats.consecutiveLost)} paquets perdus d’affilée.</p>
        </div>
      </div>
    {/if}

    <div class="counters" style="grid-template-columns: repeat(5, minmax(0, 1fr))">
      <div class="counter">
        <div class="label">Dernier</div>
        <div class="value">{stats?.recv ? ms(stats.lastMs) : '–'}</div>
      </div>
      <div class="counter">
        <div class="label">Moyenne</div>
        <div class="value" style="color: var(--accent)">{stats?.recv ? ms(stats.avgMs) : '–'}</div>
      </div>
      <div class="counter">
        <div class="label">Min / max</div>
        <div class="value">{stats?.recv ? ms(stats.minMs) : '–'}</div>
        <div class="sub">{stats?.recv ? `max ${ms(stats.maxMs)}` : ''}</div>
      </div>
      <div class="counter">
        <div class="label">Gigue</div>
        <div class="value">{stats && stats.recv > 1 ? ms(stats.jitterMs) : '–'}</div>
      </div>
      <div class="counter">
        <div class="label">Perte</div>
        <div class="value" style:color={stats && stats.lossPct > 0 ? 'var(--warning)' : undefined}>
          {stats ? pct(stats.lossPct, stats.lossPct > 0 && stats.lossPct < 10 ? 1 : 0) : '–'}
        </div>
        <div class="sub">{stats ? `${num(stats.recv)} reçus / ${num(stats.sent)} envoyés` : ''}</div>
      </div>
    </div>

    <section class="panel" aria-labelledby="lat-title">
      <div class="panel-head">
        <h2 id="lat-title">Latence</h2>
        <span class="legend muted">
          <span><i class="sw line"></i>RTT</span>
          <span><i class="sw avg"></i>moyenne</span>
          <span><i class="sw lost"></i>perdu</span>
          <span>{num(Math.min(packets.length, MAX_PACKETS))} / {num(MAX_PACKETS)} derniers paquets</span>
        </span>
      </div>
      <LatencyChart {packets} slots={MAX_PACKETS} avgMs={stats?.avgMs ?? 0} />
    </section>
  {:else}
    <div class="empty">
      Saisissez une cible puis démarrez. En ICMP, si le système refuse faute de privilèges, NetKit propose le mode
      TCP. Le traceroute arrive dans une prochaine version.
    </div>
  {/if}
</div>

<style>
  .form .target {
    flex: 3 1 220px;
  }
  .form .port input {
    width: 90px;
  }
  .form .interval input {
    width: 110px;
  }
  .actions {
    margin-left: auto;
  }
  .form-error {
    flex-basis: 100%;
    font-size: 12.5px;
    color: var(--error);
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
  .legend {
    display: flex;
    gap: 14px;
    font-size: 12.5px;
  }
  .legend span {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .sw {
    display: inline-block;
    width: 14px;
    height: 3px;
    border-radius: 2px;
  }
  .sw.line {
    background: var(--accent);
  }
  .sw.avg {
    background: repeating-linear-gradient(90deg, var(--info) 0 4px, transparent 4px 7px);
  }
  .sw.lost {
    height: 10px;
    width: 6px;
    background: rgb(240 106 106 / 0.55);
  }
</style>
