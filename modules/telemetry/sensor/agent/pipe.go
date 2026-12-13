package agent

import (
	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// Counts holds the frame stage's first-sight counts as run totals: the
// KindL2Counts record's word 0 (evictions) and word 1 (first sights
// deferred). A frame stage restart inside one agent run starts its
// counts again from 0, so Restart folds what the ended stream gave into
// a base, and the totals never fall (C13 0.6 Z-29).
type Counts struct {
	base, last [2]uint64
}

func (c *Counts) l2(r pipe3.Record) {
	c.last = [2]uint64{r.W[pipe3.CEvictions], r.W[pipe3.CDeferred]}
}

// Restart is a new pipe 3 stream inside the same agent run.
func (c *Counts) Restart() {
	c.base[0] += c.last[0]
	c.base[1] += c.last[1]
	c.last = [2]uint64{}
}

// Evictions is agent.first_sight_evictions.
func (c *Counts) Evictions() uint64 { return c.base[0] + c.last[0] }

// Deferred is counters.first_sights_deferred.
func (c *Counts) Deferred() uint64 { return c.base[1] + c.last[1] }

// Apply writes the two counts on h: word 0 into
// agent.first_sight_evictions and word 1 into
// counters.first_sights_deferred. Neither is folded into
// table_evictions, which stays the engine's and the agent's (CH-70
// §3.5, CH-71).
func (c *Counts) Apply(h *netobs.Heartbeat) {
	if h.Agent == nil {
		h.Agent = &netobs.Agent{}
	}
	e, d := c.Evictions(), c.Deferred()
	h.Agent.FirstSightEvictions, h.Counters.FirstSightsDeferred = &e, &d
}

// Pipe dispatches each record read on pipe 3: a stage record's frame
// time to the join, an overlap record into the join, the first-sight
// counts to Counts. A layer-2 first sight is returned to the caller to
// map with L2, and never enters the join (C13 0.6 §3.6).
type Pipe struct {
	Join   *Join
	Counts Counts
}

// Take dispatches r. It returns r itself when r is a KindL2 record. An
// error ends the stream.
func (p *Pipe) Take(r pipe3.Record) (*pipe3.Record, error) {
	switch r.Kind {
	case pipe3.KindStage:
		p.Join.Frame(r.W[pipe3.SLastFrameNS])
	case pipe3.KindOverlap:
		return nil, p.Join.Add(r)
	case pipe3.KindL2:
		if j := p.Join; j.live >= MaxOverlapJoinPending {
			o := j.oldest()
			j.drop(o)
			w, m := j.bit(o.k)
			*w |= m
			j.refused++
		}
		return &r, nil
	case pipe3.KindL2Counts:
		p.Counts.l2(r)
	}
	return nil, nil
}
