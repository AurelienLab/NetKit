<script lang="ts">
  import type { MonitorStatus } from './types'

  let { status }: { status: MonitorStatus } = $props()

  const map: Record<MonitorStatus, { cls: string; text: string }> = {
    running: { cls: 'info', text: 'En cours' },
    converged: { cls: 'ok', text: 'Convergé' },
    stopped: { cls: 'neutral', text: 'Arrêté' },
    error: { cls: 'err', text: 'Erreur' },
  }
  const s = $derived(map[status] ?? map.stopped)
</script>

<span class="badge {s.cls}">{s.text}</span>
