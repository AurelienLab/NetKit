<script lang="ts">
  import Icon from './Icon.svelte'
  import { removeMonitor, stopMonitor } from './state.svelte'
  import type { MonitorInfo } from './types'

  let { monitor }: { monitor: MonitorInfo } = $props()
  let busy = $state(false)

  async function run(fn: (id: string) => Promise<void>) {
    busy = true
    try {
      await fn(monitor.id)
    } finally {
      busy = false
    }
  }
</script>

{#if monitor.status === 'running'}
  <button class="btn small" disabled={busy} onclick={() => run(stopMonitor)}>
    <Icon name="stop" size={12} /> Arrêter
  </button>
{:else}
  <button class="btn small" disabled={busy} onclick={() => run(removeMonitor)}>
    <Icon name="trash" size={14} /> Retirer
  </button>
{/if}
