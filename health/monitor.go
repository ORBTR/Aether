/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 *
 * HealthMonitor tracks per-session health metrics: activity timestamps,
 * ping/pong RTT, missed pings, and EMA-smoothed latency. Extracted from
 * noiseConn to be reusable by any transport protocol (QUIC, WebSocket, gRPC).
 */
package health

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/ORBTR/aether/metrics"
	"github.com/ORBTR/aether/rtt"
)

// Monitor tracks the health state of a single transport session.
// Thread-safe: all fields protected by mu (and an embedded RTT
// estimator that has its own internal mutex).
// Composable: embed in any session struct to get health tracking.
//
// RTT tracking is delegated to rtt.Estimator (RFC 6298 SRTT/RTTVar/RTO,
// shared with the per-stream reliability layer). Monitor feeds it samples
// from ping/pong cycles via RecordPongRecv. The estimator surfaces
// SRTT, RTTVar, and RTO — the latter is the canonical "how long should
// we wait before declaring a missing reply lost?" value used by the
// keepalive subsystem to size its per-ping deadline.
type Monitor struct {
	mu             sync.RWMutex
	lastActivity   time.Time
	lastPingSent   time.Time
	lastPongRecv   time.Time
	missedPings    int
	pendingPingSeq uint32
	lastRTT        time.Duration
	rttEst         *rtt.Estimator // SRTT/RTTVar/RTO over ping-RTT samples
	closed         int32          // atomic: 1 = closed
	// probeLoss is the smoothed fraction of keepalive probes lost on a path that
	// answered a later one (RecordKeepaliveAnswer); instability is the smoothed jump
	// between consecutive pong samples as a fraction of SRTT (RecordPongRecv). Both
	// are read by aether.KeepalivePlanFor into quality.KeepaliveInputs.
	probeLoss   metrics.EWMA
	instability metrics.EWMA
	samples     uint64 // pong samples RecordPongRecv has taken, for instability's first pair
	// pingsRecv counts the PINGs the peer sent that this side answered
	// (RecordPingRecv); PingsReceived reads it.
	pingsRecv atomic.Uint64
}

// probeEWMAGain is the weight a new observation gets in probeLoss and instability: the
// gain RFC 6298 gives a new round trip in SRTT, so the three follow the path at one pace.
const probeEWMAGain = 0.125

// NewMonitor creates a health monitor with the given EMA smoothing
// factor. emaAlpha controls how much weight new RTT samples get
// (0.2 = 20% new, 80% old). Pass 0 to use the RFC 6298 default
// (α = 0.125). Outside (0, 1] also falls back to the RFC default.
func NewMonitor(emaAlpha float64) *Monitor {
	estOpts := rtt.Options{}
	if emaAlpha > 0 && emaAlpha <= 1 {
		estOpts.Alpha = emaAlpha
	}
	now := time.Now()
	return &Monitor{
		lastActivity: now,
		lastPongRecv: now,
		rttEst:       rtt.New(estOpts),
		probeLoss:    metrics.NewEWMA(probeEWMAGain, metrics.FromValue, 0),
		instability:  metrics.NewEWMA(probeEWMAGain, metrics.FromValue, 0),
	}
}

// RecordActivity updates the last-received timestamp. Called on every inbound packet.
func (m *Monitor) RecordActivity() {
	m.mu.Lock()
	m.lastActivity = time.Now()
	m.mu.Unlock()
}

// RecordPingSent records that a ping was sent with the given sequence number.
func (m *Monitor) RecordPingSent(seq uint32) {
	m.mu.Lock()
	m.lastPingSent = time.Now()
	m.pendingPingSeq = seq
	m.mu.Unlock()
}

// RecordPongRecv records that a pong was received and feeds the RTT
// sample to the underlying rtt.Estimator (RFC 6298 SRTT/RTTVar/RTO).
// The seq parameter is the sequence number echoed back in the pong
// payload. sentAt is the time the corresponding ping was sent (use
// PingSentAt() if the caller doesn't track it separately). RTT
// samples are only consumed when seq matches the pending ping
// sequence.
func (m *Monitor) RecordPongRecv(seq uint32, sentAt time.Time) {
	m.mu.Lock()
	now := time.Now()
	// lastPongRecv, missedPings and pendingPingSeq only mutate when
	// this pong actually correlates with the pending ping. A stray
	// pong with a stale or zero seq must not reset pendingPingSeq —
	// doing so makes the NEXT real pong fail the seq != 0 gate. It
	// must also not advance lastPongRecv, which would falsely satisfy
	// WaitForActivityPing's "ping succeeded" check and mask a path
	// that has stopped responding.
	if seq != 0 && seq == m.pendingPingSeq {
		sample := now.Sub(sentAt)
		if srtt := m.rttEst.SRTT(); m.samples > 0 && srtt > 0 {
			jump := float64(sample - m.lastRTT)
			if jump < 0 {
				jump = -jump
			}
			jump /= float64(srtt)
			if jump > 1 {
				jump = 1
			}
			m.instability.Observe(jump)
		}
		m.samples++
		m.lastRTT = sample
		// Delegate the RFC 6298 math to the shared estimator. Its
		// Update is internally locked, so calling under m.mu is
		// safe.
		m.rttEst.Update(sample)
		m.lastPongRecv = now
		m.missedPings = 0
		m.pendingPingSeq = 0
	}
	m.mu.Unlock()
}

// PingSentAt returns when the last ping was sent. Used by callers to pass
// sentAt to RecordPongRecv when they don't track ping timestamps separately.
func (m *Monitor) PingSentAt() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastPingSent
}

// RecordPingRecv counts one PING the peer sent. aether.ControlFrameHandler.HandlePing
// calls it for each PING it answers, on every session type, so the count is the peer's
// probing of this side and not this side's own, which RecordPingSent and RecordPongRecv
// track.
func (m *Monitor) RecordPingRecv() {
	m.pingsRecv.Add(1)
}

// PingsReceived returns how many PINGs the peer has sent on the session
// (RecordPingRecv). A peer probes a session it holds, so a count that moves says the
// peer keeps this session, which the session's received-frame count does not: that
// count includes the handshake's frames, which a peer that then refuses the session
// sends too. Each session's Metrics states it as SessionMetrics.PingsReceived.
func (m *Monitor) PingsReceived() uint64 {
	return m.pingsRecv.Load()
}

// IncrementMissedPings increments the missed ping counter and returns the new count.
func (m *Monitor) IncrementMissedPings() int {
	m.mu.Lock()
	m.missedPings++
	n := m.missedPings
	m.mu.Unlock()
	return n
}

// RecordKeepaliveAnswer records one keepalive probe answered after unanswered probes in
// a row had gone unanswered: each of those counts as a lost probe and the answer as
// one that was not, in probeLoss. A keepalive that ends the session on a silence
// records nothing, so a dead peer's misses never raise the loss its bound is read from.
func (m *Monitor) RecordKeepaliveAnswer(unanswered int) {
	m.mu.Lock()
	for i := 0; i < unanswered; i++ {
		m.probeLoss.Observe(1)
	}
	m.probeLoss.Observe(0)
	m.mu.Unlock()
}

// ProbeLoss is the smoothed fraction of keepalive probes lost on a path that went on
// answering, from 0 to 1; zero until a probe is lost.
func (m *Monitor) ProbeLoss() float64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.probeLoss.Value()
}

// Instability is one minus the path's stability: the smoothed jump between consecutive
// pong round trips as a fraction of SRTT, from 0 to 1; zero before the second sample.
func (m *Monitor) Instability() float64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.instability.Value()
}

// --- Read-only accessors (implement aether.HealthReporter) ---

// LastActivity returns when the last packet was received.
func (m *Monitor) LastActivity() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastActivity
}

// RTT returns the last measured RTT sample and the SRTT (smoothed
// EMA-style mean per RFC 6298). Backwards-compatible signature; "avg"
// is sourced from the underlying rtt.Estimator's SRTT.
func (m *Monitor) RTT() (last, avg time.Duration) {
	m.mu.RLock()
	last = m.lastRTT
	m.mu.RUnlock()
	return last, m.rttEst.SRTT()
}

// IsAlive returns true if the session has received data within the timeout.
func (m *Monitor) IsAlive(timeout time.Duration) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return time.Since(m.lastActivity) < timeout
}

// MissedPings returns the consecutive missed ping count.
func (m *Monitor) MissedPings() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.missedPings
}

// LastPongReceived returns when the last pong was received.
func (m *Monitor) LastPongReceived() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastPongRecv
}

// AvgRTT returns the SRTT (RFC 6298 smoothed mean of ping RTT samples).
// Backwards-compatible name; identical to SRTT().
func (m *Monitor) AvgRTT() time.Duration { return m.rttEst.SRTT() }

// SRTT returns the smoothed round-trip time (RFC 6298). Equivalent to
// AvgRTT — provided for naming parity with rtt.Estimator and the
// reliability layer.
func (m *Monitor) SRTT() time.Duration { return m.rttEst.SRTT() }

// SampleCount returns the number of pong samples the estimator has
// consumed. Callers use this as a confidence gate: SRTT and RTO before
// the estimator has seen at least a few correlated pongs are dominated
// by the InitialRTO seed and any first-packet jitter from gossip or
// connection establishment. A consumer that drives scaling, suppression,
// or path selection from RTT should require SampleCount() ≥ 3 before
// trusting the reading.
func (m *Monitor) SampleCount() uint64 { return m.rttEst.SampleCount() }

// RTTVar returns the smoothed RTT mean deviation (RFC 6298) over the
// ping/pong sample stream. Zero before the first pong.
func (m *Monitor) RTTVar() time.Duration { return m.rttEst.RTTVar() }

// RTO returns the canonical Probe Timeout for this session
// (SRTT + max(G, 4*RTTVar), clamped to the estimator's [MinRTO, MaxRTO]).
// Used by the keepalive subsystem to size its per-ping deadline:
// short on stable low-latency paths, long on bursty or high-RTT paths.
func (m *Monitor) RTO() time.Duration { return m.rttEst.RTO() }

// MarkClosed marks the monitor as closed. Called by the owning session on Close().
func (m *Monitor) MarkClosed() {
	atomic.StoreInt32(&m.closed, 1)
}

// IsClosed returns true if the monitor has been marked as closed.
func (m *Monitor) IsClosed() bool {
	return atomic.LoadInt32(&m.closed) == 1
}
