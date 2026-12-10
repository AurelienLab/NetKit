// Minimal force-directed layout, no dependency: O(n²) repulsion (fine up to ~600 nodes),
// springs on links, gravity towards the origin, velocity Verlet with alpha cooling (d3-force style).

export type SimNode = {
  id: string
  x: number
  y: number
  vx: number
  vy: number
  /** Fixed position while dragged, null otherwise. */
  fx: number | null
  fy: number | null
  /** Collision radius. */
  r: number
}

export type SimLink = { source: number; target: number; distance: number }

export type ForceOptions = {
  /** Repulsion strength between every pair of nodes. */
  charge?: number
  /** Spring stiffness. */
  linkStrength?: number
  /** Pull towards the origin. */
  gravity?: number
}

export class ForceLayout {
  nodes: SimNode[]
  links: SimLink[]
  alpha = 1
  alphaMin = 0.002
  alphaTarget = 0
  /** Brings alpha from 1 to alphaMin in about 420 ticks: 300 synchronous ones, then ~2 s of animated cooling. */
  alphaDecay = 1 - Math.pow(0.002, 1 / 420)
  velocityDecay = 0.4
  private charge: number
  private linkStrength: number
  private gravity: number
  private bias: number[]

  constructor(nodes: SimNode[], links: SimLink[], opts: ForceOptions = {}) {
    this.nodes = nodes
    this.links = links
    this.charge = opts.charge ?? 420
    this.linkStrength = opts.linkStrength ?? 0.7
    this.gravity = opts.gravity ?? 0.04
    // Each spring moves the less connected end more (d3 bias), which keeps hubs stable.
    const degree = new Array<number>(nodes.length).fill(0)
    for (const l of links) {
      degree[l.source]++
      degree[l.target]++
    }
    this.bias = links.map((l) => degree[l.source] / (degree[l.source] + degree[l.target] || 1))
  }

  /** Spreads nodes without a position on a phyllotaxis spiral, so the start is deterministic. */
  static seed(nodes: SimNode[], spacing = 14) {
    const angle = Math.PI * (3 - Math.sqrt(5))
    nodes.forEach((n, i) => {
      if (Number.isFinite(n.x) && Number.isFinite(n.y)) return
      const radius = spacing * Math.sqrt(i + 0.5)
      n.x = radius * Math.cos(i * angle)
      n.y = radius * Math.sin(i * angle)
    })
  }

  get settled(): boolean {
    return this.alpha < this.alphaMin && this.alphaTarget === 0
  }

  /** Raises the temperature again (e.g. while a node is dragged). */
  reheat(alpha = 0.3) {
    this.alpha = Math.max(this.alpha, alpha)
  }

  tick(iterations = 1) {
    const ns = this.nodes
    const n = ns.length
    for (let it = 0; it < iterations; it++) {
      this.alpha += (this.alphaTarget - this.alpha) * this.alphaDecay
      const alpha = this.alpha

      // Springs.
      for (let i = 0; i < this.links.length; i++) {
        const l = this.links[i]
        const s = ns[l.source]
        const t = ns[l.target]
        let dx = t.x + t.vx - s.x - s.vx || 1e-6
        let dy = t.y + t.vy - s.y - s.vy || 1e-6
        const d = Math.sqrt(dx * dx + dy * dy)
        const k = ((d - l.distance) / d) * alpha * this.linkStrength
        dx *= k
        dy *= k
        const b = this.bias[i]
        t.vx -= dx * b
        t.vy -= dy * b
        s.vx += dx * (1 - b)
        s.vy += dy * (1 - b)
      }

      // Repulsion, plus a hard push when two discs overlap.
      for (let i = 0; i < n; i++) {
        const a = ns[i]
        for (let j = i + 1; j < n; j++) {
          const b = ns[j]
          let dx = b.x - a.x
          let dy = b.y - a.y
          if (dx === 0 && dy === 0) {
            dx = (Math.random() - 0.5) * 1e-3
            dy = (Math.random() - 0.5) * 1e-3
          }
          let d2 = dx * dx + dy * dy
          const min = a.r + b.r + 8
          if (d2 < min * min) {
            const d = Math.sqrt(d2)
            const push = ((min - d) / d) * 0.5
            a.vx -= dx * push
            a.vy -= dy * push
            b.vx += dx * push
            b.vy += dy * push
          }
          d2 = Math.max(d2, 25)
          const f = (this.charge * alpha) / d2
          a.vx -= dx * f
          a.vy -= dy * f
          b.vx += dx * f
          b.vy += dy * f
        }
      }

      // Gravity and integration.
      for (const p of ns) {
        p.vx -= p.x * this.gravity * alpha
        p.vy -= p.y * this.gravity * alpha
        if (p.fx !== null && p.fy !== null) {
          p.x = p.fx
          p.y = p.fy
          p.vx = 0
          p.vy = 0
          continue
        }
        p.vx *= 1 - this.velocityDecay
        p.vy *= 1 - this.velocityDecay
        p.x += p.vx
        p.y += p.vy
      }
    }
  }
}
