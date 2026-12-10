<script lang="ts">
  import { onMount } from 'svelte'
  import Icon from '../lib/Icon.svelte'
  import { api, errorMessage, openURL } from '../lib/api'
  import { app, toast } from '../lib/state.svelte'
  import { dateTime } from '../lib/format'
  import type { Config } from '../lib/types'

  let version = $state('')
  let cfg = $state<Config | null>(null)
  let showToken = $state(false)
  let showOtxKey = $state(false)
  let saving = $state(false)
  let checking = $state(false)
  let installing = $state(false)
  let installed = $state(false)
  let formError = $state('')

  const update = $derived(app.update)

  onMount(async () => {
    try {
      version = await api.GetVersion()
    } catch {
      version = '?'
    }
    try {
      const c = await api.GetConfig()
      // Configs saved before v0.5.0 have no OTX key.
      cfg = { ...c, otxApiKey: c.otxApiKey ?? '' }
    } catch (e) {
      formError = `Lecture de la configuration impossible : ${errorMessage(e)}`
    }
  })

  async function checkUpdate() {
    checking = true
    try {
      const info = await api.CheckUpdate()
      app.update = info
      if (!info.error && !info.available) toast('NetKit est à jour', `Version ${info.current}`, 'success')
    } catch (e) {
      toast('Vérification impossible', errorMessage(e), 'error')
    } finally {
      checking = false
    }
  }

  async function applyUpdate() {
    installing = true
    try {
      await api.ApplyUpdate()
      installed = true
      if (app.update) app.update = { ...app.update, available: false }
    } catch (e) {
      toast('Mise à jour impossible', errorMessage(e), 'error')
    } finally {
      installing = false
    }
  }

  function validate(c: Config): boolean {
    const repo = c.githubRepo.trim()
    if (repo && !/^[\w.-]+\/[\w.-]+$/.test(repo)) {
      formError = 'Le dépôt doit être de la forme propriétaire/nom.'
      return false
    }
    if (!(c.dnsIntervalSec >= 5)) {
      formError = 'L’intervalle DNS doit être d’au moins 5 secondes.'
      return false
    }
    if (!(c.pingIntervalMs >= 200)) {
      formError = 'L’intervalle de ping doit être d’au moins 200 ms.'
      return false
    }
    formError = ''
    return true
  }

  async function save(e: SubmitEvent) {
    e.preventDefault()
    if (!cfg || saving || !validate(cfg)) return
    saving = true
    try {
      await api.SaveConfig({
        ...cfg,
        githubRepo: cfg.githubRepo.trim(),
        githubToken: cfg.githubToken.trim(),
        otxApiKey: cfg.otxApiKey.trim(),
        dnsIntervalSec: Math.round(cfg.dnsIntervalSec),
        pingIntervalMs: Math.round(cfg.pingIntervalMs),
      })
      toast('Réglages enregistrés', '', 'success', 3000)
    } catch (err) {
      formError = errorMessage(err)
    } finally {
      saving = false
    }
  }

  async function testNotification() {
    try {
      await api.TestNotification()
    } catch (e) {
      toast('Notification impossible', errorMessage(e), 'error')
    }
  }
</script>

<div class="page narrow">
  <header class="page-head">
    <div>
      <h1>Réglages</h1>
      <p>Configuration enregistrée localement, dans le dossier de configuration de l’utilisateur.</p>
    </div>
  </header>

  <section class="panel" aria-labelledby="ver-title">
    <div class="panel-head">
      <div>
        <h2 id="ver-title">Version</h2>
        <p class="muted small">
          NetKit <span class="mono">{version || '…'}</span>
          {#if update?.checkedAt}· dernière vérification {dateTime(update.checkedAt)}{/if}
        </p>
      </div>
      <button class="btn" onclick={checkUpdate} disabled={checking || installing}>
        <Icon name="refresh" size={15} />
        {checking ? 'Vérification…' : 'Vérifier les mises à jour'}
      </button>
    </div>

    {#if installed}
      <div class="banner info" role="status">
        <Icon name="check" />
        <div class="grow">
          <strong>Mise à jour installée</strong>
          <p>Quittez puis rouvrez NetKit pour utiliser la version {update?.latest}.</p>
        </div>
      </div>
    {:else if update?.available}
      <div class="banner info">
        <Icon name="download" />
        <div class="grow">
          <strong>NetKit {update.latest} est disponible</strong>
          <p>Version installée : {update.current}</p>
          {#if update.notes}<pre class="notes selectable">{update.notes}</pre>{/if}
        </div>
        <button class="btn primary" onclick={applyUpdate} disabled={installing}>
          <Icon name="download" size={15} />
          {installing ? 'Installation…' : 'Installer et relancer'}
        </button>
      </div>
    {:else if update?.error}
      <div class="banner warn">
        <Icon name="alert" />
        <div class="grow">
          <strong>Vérification impossible</strong>
          <p>{update.error}</p>
        </div>
      </div>
    {/if}
  </section>

  {#if cfg}
    <form class="settings" onsubmit={save} novalidate>
      <section class="panel" aria-labelledby="upd-title">
        <h2 id="upd-title">Mises à jour</h2>
        <div class="grid">
          <label class="field">
            <span>Dépôt GitHub</span>
            <input
              type="text"
              class="mono"
              bind:value={cfg.githubRepo}
              placeholder="propriétaire/NetKit"
              autocomplete="off"
              spellcheck="false"
            />
          </label>
          <label class="field">
            <span>Jeton d’accès (facultatif, dépôt privé)</span>
            <span class="row token">
              <input
                type={showToken ? 'text' : 'password'}
                class="mono grow"
                bind:value={cfg.githubToken}
                autocomplete="off"
                spellcheck="false"
              />
              <button
                type="button"
                class="btn icon-btn"
                aria-label={showToken ? 'Masquer le jeton' : 'Afficher le jeton'}
                onclick={() => (showToken = !showToken)}
              >
                <Icon name={showToken ? 'eye-off' : 'eye'} size={16} />
              </button>
            </span>
          </label>
        </div>
        <label class="check">
          <input type="checkbox" bind:checked={cfg.checkUpdatesOnStartup} />
          Vérifier les mises à jour au démarrage
        </label>
      </section>

      <section class="panel" aria-labelledby="osint-title">
        <h2 id="osint-title">Carte OSINT</h2>
        <div class="grid">
          <label class="field">
            <span>Clé API OTX (facultative)</span>
            <span class="row token">
              <input
                type={showOtxKey ? 'text' : 'password'}
                class="mono grow"
                bind:value={cfg.otxApiKey}
                autocomplete="off"
                spellcheck="false"
                aria-describedby="otx-help"
              />
              <button
                type="button"
                class="btn icon-btn"
                aria-label={showOtxKey ? 'Masquer la clé' : 'Afficher la clé'}
                onclick={() => (showOtxKey = !showOtxKey)}
              >
                <Icon name={showOtxKey ? 'eye-off' : 'eye'} size={16} />
              </button>
            </span>
          </label>
          <p id="otx-help" class="help muted">
            Débloque le DNS passif d’AlienVault OTX dans la carte OSINT. Clé gratuite sur
            <button type="button" class="link" onclick={() => openURL('https://otx.alienvault.com')}>otx.alienvault.com</button>.
          </p>
        </div>
      </section>

      <section class="panel" aria-labelledby="notif-title">
        <h2 id="notif-title">Notifications</h2>
        <div class="row between">
          <label class="check">
            <input type="checkbox" bind:checked={cfg.notifications} />
            Notifications système (fin de propagation, hôte qui ne répond plus)
          </label>
          <button type="button" class="btn small" onclick={testNotification}>
            <Icon name="bell" size={14} /> Tester
          </button>
        </div>
      </section>

      <section class="panel" aria-labelledby="int-title">
        <h2 id="int-title">Intervalles par défaut</h2>
        <div class="grid">
          <label class="field">
            <span>Propagation DNS (secondes)</span>
            <input type="number" class="mono" min="5" step="5" bind:value={cfg.dnsIntervalSec} />
          </label>
          <label class="field">
            <span>Ping (millisecondes)</span>
            <input type="number" class="mono" min="200" step="100" bind:value={cfg.pingIntervalMs} />
          </label>
        </div>
      </section>

      <div class="row footer">
        {#if formError}<p class="form-error grow" role="alert">{formError}</p>{:else}<span class="grow"></span>{/if}
        <button type="submit" class="btn primary" disabled={saving}>
          <Icon name="check" size={15} />
          {saving ? 'Enregistrement…' : 'Enregistrer'}
        </button>
      </div>
    </form>
  {:else if formError}
    <p class="form-error" role="alert">{formError}</p>
  {/if}
</div>

<style>
  .narrow {
    max-width: 860px;
  }
  .small {
    font-size: 12.5px;
    margin-top: 2px;
  }
  .settings {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .settings h2 {
    margin-bottom: 12px;
  }
  .grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 14px;
  }
  .token {
    gap: 6px;
  }
  .icon-btn {
    padding: 0 9px;
  }
  .check {
    display: flex;
    align-items: center;
    gap: 9px;
    margin-top: 14px;
    cursor: pointer;
  }
  .between {
    justify-content: space-between;
  }
  .between .check {
    margin-top: 0;
  }
  .notes {
    margin: 8px 0 0;
    padding: 10px 12px;
    font-family: var(--font-mono);
    font-size: 12.5px;
    white-space: pre-wrap;
    color: var(--text);
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    max-height: 220px;
    overflow: auto;
  }
  .footer {
    justify-content: flex-end;
  }
  .help {
    align-self: end;
    margin: 0 0 8px;
    font-size: 12.5px;
    line-height: 1.5;
  }
  .link {
    padding: 0;
    font: inherit;
    color: var(--info);
    background: none;
    border: none;
    cursor: pointer;
  }
  .link:hover {
    text-decoration: underline;
  }
  .form-error {
    color: var(--error);
    font-size: 13px;
  }
</style>
