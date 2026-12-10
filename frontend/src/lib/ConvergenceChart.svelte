<script lang="ts">
  import { num, pct, time } from './format'
  import type { ConvergencePoint } from './state.svelte'

  let { points }: { points: ConvergencePoint[] } = $props()

  let width = $state(600)
  const height = 190
  const pad = { l: 44, r: 14, t: 12, b: 26 }

  const plotW = $derived(Math.max(10, width - pad.l - pad.r))
  const plotH = height - pad.t - pad.b

  const coords = $derived(
    points.map((p, i) => {
      const ratio = p.total ? p.upToDate / p.total : 0
      const x = pad.l + (points.length === 1 ? plotW / 2 : (i / (points.length - 1)) * plotW)
      const y = pad.t + (1 - ratio) * plotH
      return { x, y, p, ratio }
    }),
  )
  const line = $derived(coords.map((c, i) => `${i ? 'L' : 'M'}${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(''))
  const area = $derived(
    coords.length > 1
      ? `${line}L${coords[coords.length - 1].x.toFixed(1)},${pad.t + plotH}L${coords[0].x.toFixed(1)},${pad.t + plotH}Z`
      : '',
  )
  const showDots = $derived(coords.length <= 40)
  const ticks = [0, 0.5, 1]
</script>

<div class="chart" bind:clientWidth={width}>
  <svg
    {width}
    {height}
    role="img"
    aria-label={points.length
      ? `Convergence : ${num(points.length)} passes, ${pct((coords[coords.length - 1].ratio) * 100)} à jour à la dernière`
      : 'Convergence : aucune passe'}
  >
    {#each ticks as t (t)}
      {@const y = pad.t + (1 - t) * plotH}
      <line x1={pad.l} x2={pad.l + plotW} y1={y} y2={y} class="grid" />
      <text x={pad.l - 8} y={y + 4} text-anchor="end" class="axis">{pct(t * 100)}</text>
    {/each}
    {#if coords.length}
      {#if area}<path d={area} class="area" />{/if}
      {#if coords.length > 1}<path d={line} class="line" />{/if}
      {#if showDots || coords.length === 1}
        {#each coords as c, i (i)}
          <circle cx={c.x} cy={c.y} r="3.2" class="dot">
            <title>Passe {i + 1} à {time(c.p.at)} : {c.p.upToDate} / {c.p.total}</title>
          </circle>
        {/each}
      {/if}
      <text x={pad.l} y={height - 6} class="axis">passe 1</text>
      {#if coords.length > 1}
        <text x={pad.l + plotW} y={height - 6} text-anchor="end" class="axis">passe {num(coords.length)}</text>
      {/if}
    {:else}
      <text x={pad.l + plotW / 2} y={pad.t + plotH / 2} text-anchor="middle" class="axis">En attente de données</text>
    {/if}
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
    stroke-width: 1;
  }
  .axis {
    fill: var(--muted);
    font-family: var(--font-mono);
    font-size: 11px;
  }
  .area {
    fill: rgb(53 201 165 / 0.12);
  }
  .line {
    fill: none;
    stroke: var(--accent);
    stroke-width: 2;
    stroke-linejoin: round;
  }
  .dot {
    fill: var(--panel);
    stroke: var(--accent);
    stroke-width: 2;
  }
</style>
