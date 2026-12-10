<script lang="ts">
  import { ms, num } from './format'
  import type { Packet } from './types'

  let { packets, slots = 120, avgMs = 0 }: { packets: Packet[]; slots?: number; avgMs?: number } = $props()

  let width = $state(700)
  const height = 220
  const pad = { l: 52, r: 14, t: 12, b: 24 }

  const plotW = $derived(Math.max(10, width - pad.l - pad.r))
  const plotH = height - pad.t - pad.b

  /** Axis maximum as 4 × a round step (5, 10, 15, 20, 25, 50, 75, 100… ms), so every tick is an integer. */
  function niceMax(v: number): number {
    const target = Math.max(20, v * 1.1) / 4
    const mag = 10 ** Math.floor(Math.log10(target))
    for (const s of [1, 1.5, 2, 2.5, 5, 7.5, 10]) if (s * mag >= target && Number.isInteger(s * mag)) return 4 * s * mag
    return 40 * mag
  }

  const visible = $derived(packets.slice(-slots))
  const maxRtt = $derived(niceMax(Math.max(0, ...visible.filter((p) => !p.lost).map((p) => p.rttMs))))
  const step = $derived(plotW / Math.max(1, slots - 1))
  // Newest packet on the right edge.
  const xOf = (i: number) => pad.l + (slots - visible.length + i) * step
  const yOf = (v: number) => pad.t + (1 - Math.min(v, maxRtt) / maxRtt) * plotH

  const path = $derived.by(() => {
    let d = ''
    let pen = false
    visible.forEach((p, i) => {
      if (p.lost) {
        pen = false
        return
      }
      d += `${pen ? 'L' : 'M'}${xOf(i).toFixed(1)},${yOf(p.rttMs).toFixed(1)}`
      pen = true
    })
    return d
  })
  const lost = $derived(visible.map((p, i) => ({ p, i })).filter((x) => x.p.lost))
  const ticks = $derived([0, 0.25, 0.5, 0.75, 1].map((t) => t * maxRtt))
  const lostCount = $derived(lost.length)
</script>

<div class="chart" bind:clientWidth={width}>
  <svg
    {width}
    {height}
    role="img"
    aria-label={`Latence des ${num(visible.length)} derniers paquets${avgMs ? `, moyenne ${ms(avgMs)}` : ''}, ${num(lostCount)} perdu${lostCount > 1 ? 's' : ''}`}
  >
    {#each ticks as v (v)}
      <line x1={pad.l} x2={pad.l + plotW} y1={yOf(v)} y2={yOf(v)} class="grid" />
      <text x={pad.l - 8} y={yOf(v) + 4} text-anchor="end" class="axis">{num(v)}{v === maxRtt ? ' ms' : ''}</text>
    {/each}

    {#each lost as l (l.p.seq)}
      <rect x={xOf(l.i) - Math.max(1.5, step / 2)} y={pad.t} width={Math.max(3, step)} height={plotH} class="lost">
        <title>Paquet {l.p.seq} perdu</title>
      </rect>
    {/each}

    {#if avgMs > 0 && avgMs <= maxRtt}
      <line x1={pad.l} x2={pad.l + plotW} y1={yOf(avgMs)} y2={yOf(avgMs)} class="avg" />
    {/if}

    {#if path}<path d={path} class="line" />{/if}
    {#if visible.length && !visible[visible.length - 1].lost}
      {@const last = visible[visible.length - 1]}
      <circle cx={xOf(visible.length - 1)} cy={yOf(last.rttMs)} r="3.5" class="head" />
    {/if}

    {#if !visible.length}
      <text x={pad.l + plotW / 2} y={pad.t + plotH / 2} text-anchor="middle" class="axis">En attente de paquets</text>
    {/if}
    <text x={pad.l} y={height - 4} class="axis">−{num(slots)} paquets</text>
    <text x={pad.l + plotW} y={height - 4} text-anchor="end" class="axis">maintenant</text>
  </svg>
</div>

<style>
  .chart {
    width: 100%;
  }
  svg {
    display: block;
  }
  .grid {
    stroke: #222c38;
  }
  .axis {
    fill: var(--muted);
    font-family: var(--font-mono);
    font-size: 11px;
  }
  .line {
    fill: none;
    stroke: var(--accent);
    stroke-width: 1.8;
    stroke-linejoin: round;
  }
  .head {
    fill: var(--accent);
  }
  .avg {
    stroke: var(--info);
    stroke-dasharray: 4 4;
    opacity: 0.7;
  }
  .lost {
    fill: rgb(240 106 106 / 0.35);
  }
</style>
