<script lang="ts">
  // Force-directed SVG map of an OSINT graph: wheel zoom around the cursor, background drag to pan,
  // node drag (pinned while dragged), click to select. Layout in ./force.ts.
  import { untrack } from 'svelte'
  import Icon from './Icon.svelte'
  import { ForceLayout, type SimLink, type SimNode } from './force'
  import { KIND_COLOR, KIND_LABEL, NODE_RADIUS } from './osint'
  import type { OSINTEdge, OSINTNode, OSINTNodeKind } from './types'

  let {
    nodes,
    edges,
    selectedId = '',
    onselect,
  }: {
    nodes: OSINTNode[]
    edges: OSINTEdge[]
    selectedId?: string
    /** Node id, or '' when the background is clicked. */
    onselect: (id: string) => void
  } = $props()

  /** Beyond this many nodes, labels only show for the hovered / selected node and its neighbours. */
  const LABEL_LIMIT = 150
  const SYNC_TICKS = 300
  /** Incremental update: new nodes appear this far from their first placed neighbour, then the layout warms up. */
  const SPAWN_RADIUS = 40
  const REHEAT_ALPHA = 0.6
  const FRESH_MS = 2000
  const MIN_K = 0.15
  const MAX_K = 4
  const LINK_DISTANCE: Record<OSINTEdge['kind'], number> = {
    sub: 70,
    a: 46,
    aaaa: 46,
    cname: 46,
    ns: 80,
    mx: 80,
    asn: 56,
    hosts: 60,
    announces: 52,
  }
  /** Seeding order: the starting point at the centre, then hubs, then leaves. */
  const SEED_RANK: Record<OSINTNodeKind, number> = { domain: 0, asn: 1, ip: 2, ns: 3, mx: 3, subdomain: 4, prefix: 4 }
  const LEGEND: OSINTNodeKind[] = ['domain', 'subdomain', 'ip', 'asn', 'prefix', 'ns']

  /** Legend entries for the kinds present in the graph (NS stands for NS / MX). */
  const legend = $derived.by(() => {
    const present = new Set(nodes.map((n) => n.kind))
    return LEGEND.filter((k) => present.has(k) || (k === 'ns' && present.has('mx')))
  })
  const hasAnnounces = $derived(edges.some((e) => e.kind === 'announces'))

  let wrap: HTMLDivElement | undefined = $state()
  let svg: SVGSVGElement | undefined = $state()
  let view = $state({ x: 0, y: 0, k: 1 })
  /** Snapshot of the simulation published to the template (indices match `items`). */
  let items = $state.raw<OSINTNode[]>([])
  let links = $state.raw<(SimLink & { kind: OSINTEdge['kind'] })[]>([])
  let pts = $state.raw<{ x: number; y: number }[]>([])
  let hoveredId = $state('')
  let grabbing = $state(false)
  /** Nodes added by the last incremental update, highlighted for FRESH_MS. */
  let fresh = $state.raw<Set<string>>(new Set())
  let freshTimer: ReturnType<typeof setTimeout> | undefined

  let sim: ForceLayout | null = null
  let simNodes: SimNode[] = []
  let raf = 0
  /** Once the user zooms or pans, the view is no longer refitted automatically. */
  let userMoved = false
  /** After an incremental update the view stays where it is when the layout settles. */
  let keepView = false

  const reducedMotion = () => window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false

  function simLinks(ns: OSINTNode[], es: OSINTEdge[]) {
    const index = new Map(ns.map((n, i) => [n.id, i]))
    const ls: (SimLink & { kind: OSINTEdge['kind'] })[] = []
    for (const e of es) {
      const s = index.get(e.from)
      const t = index.get(e.to)
      if (s === undefined || t === undefined || s === t) continue
      ls.push({ source: s, target: t, distance: LINK_DISTANCE[e.kind] ?? 60, kind: e.kind })
    }
    return ls
  }

  const newSimNode = (n: OSINTNode): SimNode => ({
    id: n.id,
    x: NaN,
    y: NaN,
    vx: 0,
    vy: 0,
    fx: null,
    fy: null,
    r: NODE_RADIUS[n.kind] ?? 6,
  })

  /**
   * New nodes and edges. When every node already laid out is still there and some are new (an extension of the
   * map), the layout is updated in place; otherwise it is rebuilt from scratch.
   */
  function update(ns: OSINTNode[], es: OSINTEdge[]) {
    const ids = new Set(ns.map((n) => n.id))
    const incremental = simNodes.length > 0 && sim !== null && simNodes.every((n) => ids.has(n.id))
    if (incremental) extend(ns, es)
    else build(ns, es)
  }

  /**
   * Incremental update: placed nodes keep their position, each new node appears next to its first placed neighbour
   * (or at the centre), then the layout warms up again without refitting the view; new nodes are highlighted.
   */
  function extend(ns: OSINTNode[], es: OSINTEdge[]) {
    cancelAnimationFrame(raf)
    raf = 0
    const old = new Map(simNodes.map((n) => [n.id, n]))
    const next = ns.map((n) => old.get(n.id) ?? newSimNode(n))
    const added = next.filter((n) => !old.has(n.id))
    const ls = simLinks(ns, es)

    const adjacency = new Map<number, number[]>()
    for (const l of ls) {
      ;(adjacency.get(l.source) ?? adjacency.set(l.source, []).get(l.source)!).push(l.target)
      ;(adjacency.get(l.target) ?? adjacency.set(l.target, []).get(l.target)!).push(l.source)
    }
    const placed = (n: SimNode) => Number.isFinite(n.x) && Number.isFinite(n.y)
    // Several passes so that a chain of new nodes (domain → subdomains) grows from its placed end.
    let pending = next.map((n, i) => i).filter((i) => !placed(next[i]))
    while (pending.length) {
      const left: number[] = []
      for (const i of pending) {
        const anchor = (adjacency.get(i) ?? []).map((j) => next[j]).find(placed)
        if (!anchor) {
          left.push(i)
          continue
        }
        const a = Math.random() * 2 * Math.PI
        next[i].x = anchor.x + SPAWN_RADIUS * Math.cos(a)
        next[i].y = anchor.y + SPAWN_RADIUS * Math.sin(a)
      }
      if (left.length === pending.length) {
        // No placed neighbour at all: at the centre of the layout, slightly jittered.
        for (const i of left) {
          next[i].x = (Math.random() - 0.5) * 2
          next[i].y = (Math.random() - 0.5) * 2
        }
        break
      }
      pending = left
    }

    simNodes = next
    const alphaTarget = sim?.alphaTarget ?? 0
    sim = new ForceLayout(simNodes, ls)
    sim.alpha = REHEAT_ALPHA
    sim.alphaTarget = alphaTarget
    keepView = true
    if (reducedMotion()) while (!sim.settled) sim.tick()
    items = ns
    links = ls
    publish()
    loop()

    clearTimeout(freshTimer)
    fresh = new Set(added.map((n) => n.id))
    if (added.length) freshTimer = setTimeout(() => (fresh = new Set()), FRESH_MS)
  }

  function build(ns: OSINTNode[], es: OSINTEdge[]) {
    cancelAnimationFrame(raf)
    raf = 0
    userMoved = false
    keepView = false
    clearTimeout(freshTimer)
    fresh = new Set()
    simNodes = ns.map(newSimNode)
    const ls = simLinks(ns, es)
    const order = ns.map((n, i) => ({ i, rank: SEED_RANK[n.kind] ?? 5 })).sort((a, b) => a.rank - b.rank || a.i - b.i)
    ForceLayout.seed(order.map((o) => simNodes[o.i]))
    sim = new ForceLayout(simNodes, ls)
    sim.tick(SYNC_TICKS)
    if (reducedMotion()) while (!sim.settled) sim.tick()
    items = ns
    links = ls
    publish()
    fit()
    loop()
  }

  function publish() {
    pts = simNodes.map((n) => ({ x: n.x, y: n.y }))
  }

  function loop() {
    if (raf || !sim || sim.settled) return
    const step = () => {
      raf = 0
      if (!sim) return
      sim.tick()
      publish()
      if (!sim.settled) raf = requestAnimationFrame(step)
      else if (!userMoved && !keepView) fit()
    }
    raf = requestAnimationFrame(step)
  }

  $effect(() => {
    const ns = nodes
    const es = edges
    untrack(() => update(ns, es))
    return () => {
      cancelAnimationFrame(raf)
      raf = 0
    }
  })

  $effect(() => () => clearTimeout(freshTimer))

  const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v))

  /** Fits the whole graph in the viewport ("Recentrer"). */
  function fit() {
    const w = wrap?.clientWidth || 800
    const h = wrap?.clientHeight || 560
    if (!simNodes.length) {
      view = { x: w / 2, y: h / 2, k: 1 }
      return
    }
    let minX = Infinity
    let minY = Infinity
    let maxX = -Infinity
    let maxY = -Infinity
    for (const n of simNodes) {
      minX = Math.min(minX, n.x - n.r)
      minY = Math.min(minY, n.y - n.r)
      // Room for the label on the right.
      maxX = Math.max(maxX, n.x + n.r + 60)
      maxY = Math.max(maxY, n.y + n.r)
    }
    const pad = 36
    const k = clamp(Math.min((w - 2 * pad) / Math.max(maxX - minX, 1), (h - 2 * pad) / Math.max(maxY - minY, 1)), MIN_K, 1.6)
    view = { k, x: w / 2 - ((minX + maxX) / 2) * k, y: h / 2 - ((minY + maxY) / 2) * k }
  }

  function recenter() {
    userMoved = false
    keepView = false
    fit()
  }

  // Keep the whole graph in view when the panel is resized, until the user zooms or pans.
  $effect(() => {
    const el = wrap
    if (!el || typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(() => {
      if (!userMoved) fit()
    })
    ro.observe(el)
    return () => ro.disconnect()
  })

  // Wheel zoom around the cursor (non-passive listener so the page does not scroll).
  $effect(() => {
    const el = svg
    if (!el) return
    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      const r = el.getBoundingClientRect()
      const mx = e.clientX - r.left
      const my = e.clientY - r.top
      const k = clamp(view.k * Math.exp(-e.deltaY * (e.deltaMode === 1 ? 0.05 : 0.0015)), MIN_K, MAX_K)
      const f = k / view.k
      view = { k, x: mx - (mx - view.x) * f, y: my - (my - view.y) * f }
      userMoved = true
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  })

  type Drag =
    | { mode: 'node'; index: number; sx: number; sy: number; moved: boolean }
    | { mode: 'pan'; sx: number; sy: number; ox: number; oy: number; moved: boolean }
  let drag: Drag | null = null

  function toSim(e: PointerEvent) {
    const r = svg!.getBoundingClientRect()
    return { x: (e.clientX - r.left - view.x) / view.k, y: (e.clientY - r.top - view.y) / view.k }
  }

  function nodeDown(e: PointerEvent, index: number) {
    if (e.button !== 0) return
    e.stopPropagation()
    svg?.setPointerCapture(e.pointerId)
    drag = { mode: 'node', index, sx: e.clientX, sy: e.clientY, moved: false }
  }

  function bgDown(e: PointerEvent) {
    if (e.button !== 0) return
    svg?.setPointerCapture(e.pointerId)
    drag = { mode: 'pan', sx: e.clientX, sy: e.clientY, ox: view.x, oy: view.y, moved: false }
  }

  function pointerMove(e: PointerEvent) {
    const d = drag
    if (!d) return
    const dx = e.clientX - d.sx
    const dy = e.clientY - d.sy
    if (!d.moved) {
      if (Math.hypot(dx, dy) < 3) return
      d.moved = true
      grabbing = true
      userMoved = true
      if (d.mode === 'node' && sim) {
        sim.alphaTarget = 0.25
        sim.reheat(0.25)
      }
    }
    if (d.mode === 'node') {
      const p = toSim(e)
      const n = simNodes[d.index]
      n.fx = n.x = p.x
      n.fy = n.y = p.y
      if (reducedMotion()) publish()
      else loop()
    } else {
      view = { ...view, x: d.ox + dx, y: d.oy + dy }
    }
  }

  function pointerUp() {
    const d = drag
    if (!d) return
    drag = null
    grabbing = false
    if (d.mode === 'node') {
      const n = simNodes[d.index]
      n.fx = null
      n.fy = null
      if (sim) sim.alphaTarget = 0
      if (!d.moved) onselect(n.id)
    } else if (!d.moved) {
      onselect('')
    }
  }

  function nodeKey(e: KeyboardEvent, id: string) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      onselect(id)
    }
  }

  const neighbours = $derived.by(() => {
    const set = new Set<string>()
    const focus = selectedId || hoveredId
    if (!focus) return set
    for (const l of links) {
      const s = items[l.source]?.id
      const t = items[l.target]?.id
      if (s === focus && t) set.add(t)
      if (t === focus && s) set.add(s)
    }
    return set
  })

  const allLabels = $derived(items.length <= LABEL_LIMIT)
  const showLabel = (id: string) =>
    allLabels || id === hoveredId || id === selectedId || (selectedId !== '' && neighbours.has(id))
  const dimmed = (id: string) => selectedId !== '' && id !== selectedId && !neighbours.has(id)
  const incident = (l: SimLink) =>
    selectedId !== '' && (items[l.source]?.id === selectedId || items[l.target]?.id === selectedId)
</script>

<div class="graph" bind:this={wrap}>
  <svg
    bind:this={svg}
    class:grabbing
    role="application"
    aria-label="Carte des nœuds et de leurs relations"
    onpointerdown={bgDown}
    onpointermove={pointerMove}
    onpointerup={pointerUp}
    onpointercancel={pointerUp}
  >
    <g transform="translate({view.x} {view.y}) scale({view.k})">
      <g class="edges">
        {#each links as l, i (i)}
          {@const a = pts[l.source]}
          {@const b = pts[l.target]}
          {#if a && b}
            <line
              x1={a.x}
              y1={a.y}
              x2={b.x}
              y2={b.y}
              class="edge {l.kind}"
              class:hot={incident(l)}
              class:dim={selectedId !== '' && !incident(l)}
              vector-effect="non-scaling-stroke"
            />
          {/if}
        {/each}
      </g>
      <g class="nodes">
        {#each items as n, i (n.id)}
          {@const p = pts[i]}
          {@const r = NODE_RADIUS[n.kind] ?? 6}
          {#if p}
            <g
              class="node"
              class:dim={dimmed(n.id)}
              transform="translate({p.x} {p.y})"
              role="button"
              tabindex="0"
              aria-label="{KIND_LABEL[n.kind]} {n.label}{n.flagged ? ', signalé' : ''}"
              aria-pressed={n.id === selectedId}
              onpointerdown={(e) => nodeDown(e, i)}
              onpointerenter={() => (hoveredId = n.id)}
              onpointerleave={() => {
                if (hoveredId === n.id) hoveredId = ''
              }}
              onkeydown={(e) => nodeKey(e, n.id)}
            >
              {#if fresh.has(n.id)}
                <circle r={r + 9} class="fresh-halo" />
              {/if}
              {#if n.id === selectedId}
                <circle r={r + (n.flagged ? 8 : 5)} class="sel-ring" />
              {/if}
              {#if n.flagged}
                <circle r={r + 3.5} class="flag-ring" />
              {/if}
              {#if n.kind === 'prefix'}
                <rect x={-r} y={-r} width={r * 2} height={r * 2} rx="1.5" fill={KIND_COLOR[n.kind]} class="disc" />
              {:else}
                <circle {r} fill={KIND_COLOR[n.kind]} class="disc" class:pivot={n.kind === 'domain' && !!n.data.pivot} />
              {/if}
              {#if showLabel(n.id)}
                <text x={r + 5} y="4" class:strong={n.id === selectedId || n.kind === 'domain'}>{n.label}</text>
              {/if}
            </g>
          {/if}
        {/each}
      </g>
    </g>
  </svg>

  <div class="tools">
    <button type="button" class="btn small" onclick={recenter} title="Ajuster la vue à l’ensemble du graphe">
      <Icon name="focus" size={14} />
      Recentrer
    </button>
  </div>

  <ul class="legend" aria-label="Légende">
    {#each legend as k (k)}
      <li>
        <svg width="14" height="14" viewBox="-7 -7 14 14" aria-hidden="true">
          {#if k === 'prefix'}
            <rect x="-4.5" y="-4.5" width="9" height="9" rx="1" fill={KIND_COLOR[k]} />
          {:else}
            <circle r={k === 'domain' ? 6 : k === 'asn' ? 5.5 : k === 'ip' ? 4.5 : 3.5} fill={KIND_COLOR[k]} />
          {/if}
        </svg>
        {k === 'ns' ? 'NS / MX' : KIND_LABEL[k]}
      </li>
    {/each}
    {#if hasAnnounces}
      <li>
        <svg width="14" height="14" viewBox="-7 -7 14 14" aria-hidden="true">
          <line x1="-6" y1="0" x2="6" y2="0" class="edge announces" />
        </svg>
        Annonce (ASN → préfixe)
      </li>
    {/if}
    <li>
      <svg width="14" height="14" viewBox="-7 -7 14 14" aria-hidden="true">
        <circle r="5" fill="none" stroke="var(--error)" stroke-width="2" />
      </svg>
      Signalé
    </li>
  </ul>

  <p class="hint">Molette : zoom · glisser le fond : déplacer · clic : détails</p>
</div>

<style>
  .graph {
    position: relative;
    height: 100%;
    min-height: 420px;
    overflow: hidden;
    background:
      radial-gradient(circle at center, #131a22 0%, var(--bg) 70%);
    border: 1px solid var(--border);
    border-radius: var(--radius);
  }
  svg {
    display: block;
    width: 100%;
    height: 100%;
    cursor: grab;
    touch-action: none;
  }
  svg.grabbing {
    cursor: grabbing;
  }

  .edge {
    stroke: #2f3b4c;
    stroke-width: 1.2;
  }
  .edge.sub {
    stroke: #283342;
  }
  .edge.asn {
    stroke: #4a3d27;
  }
  .edge.hosts {
    stroke-dasharray: 4 3;
  }
  .edge.announces {
    stroke: #2c4560;
  }
  .edge.hot {
    stroke: var(--accent);
    stroke-opacity: 0.8;
    stroke-width: 1.6;
  }
  .edge.dim {
    stroke-opacity: 0.35;
  }

  .node {
    cursor: pointer;
    outline: none;
  }
  .node.dim {
    opacity: 0.35;
  }
  .disc {
    stroke: var(--bg);
    stroke-width: 1.5;
  }
  .disc.pivot {
    fill-opacity: 0.45;
    stroke: var(--accent);
    stroke-dasharray: 3 2;
  }
  .node:hover .disc,
  .node:focus-visible .disc {
    stroke: var(--text);
  }
  .flag-ring {
    fill: none;
    stroke: var(--error);
    stroke-width: 2;
  }
  .fresh-halo {
    fill: var(--accent);
    fill-opacity: 0.18;
    stroke: var(--accent);
    stroke-width: 2;
    stroke-opacity: 0.9;
    pointer-events: none;
    animation: fresh-fade 2s ease-out forwards;
  }
  @keyframes fresh-fade {
    0%,
    60% {
      opacity: 1;
    }
    100% {
      opacity: 0;
    }
  }
  @media (prefers-reduced-motion: reduce) {
    .fresh-halo {
      animation: none;
    }
  }
  .sel-ring {
    fill: none;
    stroke: var(--text);
    stroke-width: 1.4;
    stroke-dasharray: 3 2;
  }
  text {
    font-family: var(--font-mono);
    font-size: 10.5px;
    fill: #c9d3dd;
    paint-order: stroke;
    stroke: var(--bg);
    stroke-width: 3px;
    stroke-linejoin: round;
    pointer-events: none;
  }
  text.strong {
    fill: var(--text);
    font-weight: 600;
  }

  .tools {
    position: absolute;
    top: 10px;
    right: 10px;
  }
  .legend {
    position: absolute;
    left: 10px;
    bottom: 10px;
    display: flex;
    flex-direction: column;
    gap: 3px;
    margin: 0;
    padding: 8px 10px;
    list-style: none;
    font-size: 12px;
    color: var(--muted);
    background: rgb(23 30 39 / 0.9);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    pointer-events: none;
  }
  .legend li {
    display: flex;
    align-items: center;
    gap: 7px;
  }
  .legend svg {
    width: 14px;
    height: 14px;
    cursor: default;
  }
  .hint {
    position: absolute;
    right: 12px;
    bottom: 10px;
    font-size: 11.5px;
    color: #6f7c8b;
    pointer-events: none;
  }
</style>
