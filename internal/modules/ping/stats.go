// Package ping measures latency to a host with ICMP echo or TCP connects.
package ping

import (
	"math"
	"time"
)

// Packet is one probe outcome, sent to the UI.
type Packet struct {
	Seq   int       `json:"seq"`
	RTTMs float64   `json:"rttMs"`
	TTL   int       `json:"ttl"`
	At    time.Time `json:"at"`
	Lost  bool      `json:"lost"`
}

// Stats summarises a ping session.
type Stats struct {
	Target          string  `json:"target"`
	IP              string  `json:"ip"`
	Proto           string  `json:"proto"`
	Sent            int     `json:"sent"`
	Recv            int     `json:"recv"`
	LossPct         float64 `json:"lossPct"`
	LastMs          float64 `json:"lastMs"`
	MinMs           float64 `json:"minMs"`
	AvgMs           float64 `json:"avgMs"`
	MaxMs           float64 `json:"maxMs"`
	JitterMs        float64 `json:"jitterMs"`
	ConsecutiveLost int     `json:"consecutiveLost"`
}

// Calc accumulates packet outcomes into Stats. It has no I/O so it can be
// tested with simulated sequences. Not safe for concurrent use.
type Calc struct {
	Target, IP, Proto string

	sent, recv, lost int
	last, min, max   float64
	sum              float64
	jitterSum        float64
	jitterN          int
	prev             float64
	hasPrev          bool
	consecutiveLost  int
}

// Sent records a probe going out.
func (c *Calc) Sent() { c.sent++ }

// Recv records a reply with its round-trip time in milliseconds.
func (c *Calc) Recv(rttMs float64) {
	c.recv++
	c.last = rttMs
	if c.recv == 1 || rttMs < c.min {
		c.min = rttMs
	}
	if rttMs > c.max {
		c.max = rttMs
	}
	c.sum += rttMs
	if c.hasPrev {
		c.jitterSum += math.Abs(rttMs - c.prev)
		c.jitterN++
	}
	c.prev, c.hasPrev = rttMs, true
	c.consecutiveLost = 0
}

// Lost records a probe that got no reply in time.
func (c *Calc) Lost() {
	c.lost++
	c.consecutiveLost++
}

// ConsecutiveLost is the current run of lost probes.
func (c *Calc) ConsecutiveLost() int { return c.consecutiveLost }

// Stats returns a snapshot. Loss is computed over settled probes (replied or
// declared lost) so that in-flight probes do not count as losses.
func (c *Calc) Stats() Stats {
	s := Stats{
		Target: c.Target, IP: c.IP, Proto: c.Proto,
		Sent: c.sent, Recv: c.recv,
		LastMs: round2(c.last), MinMs: round2(c.min), MaxMs: round2(c.max),
		ConsecutiveLost: c.consecutiveLost,
	}
	if settled := c.recv + c.lost; settled > 0 {
		s.LossPct = round2(float64(c.lost) * 100 / float64(settled))
	}
	if c.recv > 0 {
		s.AvgMs = round2(c.sum / float64(c.recv))
	}
	if c.jitterN > 0 {
		s.JitterMs = round2(c.jitterSum / float64(c.jitterN))
	}
	return s
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func durMs(d time.Duration) float64 { return round2(float64(d) / float64(time.Millisecond)) }
