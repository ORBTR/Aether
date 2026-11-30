/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */

package congestion

import (
	"sync"
	"time"

	"github.com/ORBTR/aether/metrics"
)

// TLP (Tail Loss Probe) per RFC 8985 §7.
//
// Solves the deadlock case where:
//   - Data is in flight
//   - cwnd has been collapsed to its floor by accumulated OnLoss events
//   - inFlight >= cwnd, so the sender can't send any new packet under
//     congestion control
//   - No new ACK arrives because the receiver has nothing new to ACK
//   - Without further ACKs, RACK has nothing to advance fack with, so
//     it never declares the stuck packet lost
//   - Without RACK declarations, RTO is the only path forward — but
//     each RTO retransmit again triggers OnLoss, perpetuating the
//     collapsed cwnd
//
// TLP breaks the deadlock by sending exactly one packet OUTSIDE the cwnd
// when no ACK has arrived for PTO (Probe Timeout) seconds. The TLP probe
// elicits an ACK (or a SACK that reveals the loss), giving RACK the data
// it needs to make a decision and break the deadlock.
//
// TLP packets are NOT counted against cwnd; they're a transport-layer
// admission to the network outside congestion control. This is the same
// rule TCP and QUIC use (RFC 8985 §7.5, RFC 9002 §6.2.4).
//
// Per-stream state. The reliability layer owns one *TLP per noiseStream
// and arms it when there's data in flight.
type TLP struct {
	mu sync.Mutex

	// scheduledAt is the wall-clock time the next TLP probe should fire.
	// Zero = TLP is not currently armed (no data in flight, or we just
	// fired and are waiting for the response).
	scheduledAt time.Time

	// pendingProbeSeq is the SeqNo of the in-flight TLP probe (zero if
	// none in flight). Set by MarkProbeSent when the adapter actually
	// transmits the probe; cleared by MarkProbeAcked when the probe
	// returns. Used to suppress double-probes on the next tick if the
	// previous probe is still outstanding.
	pendingProbeSeq uint32
	probePending    bool

	// consecutiveProbes counts back-to-back probes without an
	// intervening ACK. Caps at maxConsecutiveProbes — beyond that we
	// declare the path dead and let the session-level stall detector
	// take over (probe-before-close → final close). Per RFC 8985 §7.5
	// this is bounded to avoid unbounded probe traffic on a fully
	// black-holed path.
	consecutiveProbes int

	// minRTT seeds PTO computation. SRTT is preferred when available
	// (PTO = 2*SRTT + max_ack_delay), but PTO must not collapse below
	// a floor on sub-millisecond paths.
	srtt time.Duration

	// maxAckDelay is the peer's advertised maximum ACK delay used
	// in PTO = 2*SRTT + max_ack_delay. Lifecycle:
	//   1. NewTLP initialises to tlpDefaultMaxAckDelay (25ms, QUIC default).
	//   2. SetMaxAckDelay seeds it at session-open with the value the
	//      peer advertised in its Noise handshake NodeInfo payload
	//      (RFC 9002 §6.2's full handshake-capability exchange — see
	//      crypto/identity.NodeInfo.MaxAckDelayUS). Falls back to the
	//      receiver-side approximation max(ACKPolicy.MaxDelay, SRTT/4)
	//      when the peer didn't advertise (a NodeInfo without the field,
	//      the minimal encoding an over-conn substrate sends).
	//   3. UpdateMaxAckDelay's EWMA tracks the value from inbound
	//      CompositeACK AckDelay fields once data flow is established,
	//      rising by a quarter and falling by a sixteenth of the gap.
	// It holds nanoseconds.
	maxAckDelay metrics.EWMA
}

const (
	// tlpPTOFloor — the minimum PTO. Without this, sub-ms RTT paths
	// would fire TLPs every microsecond.
	tlpPTOFloor = 10 * time.Millisecond

	// tlpPTOCeiling — upper bound on PTO. A path with multi-second
	// RTT shouldn't disable TLP entirely; capping at 1s keeps the
	// probe responsive without being aggressive.
	tlpPTOCeiling = 1 * time.Second

	// tlpPTOMultiplier — RFC 8985 §7.2 specifies 2*SRTT + max_ack_delay.
	tlpPTOMultiplier = 2

	// tlpDefaultMaxAckDelay — pre-handshake fallback for max_ack_delay.
	// Matches QUIC default. NewTLP uses this until SetMaxAckDelay
	// installs the peer-advertised value from the Noise handshake (or
	// the receiver-side approximation if the peer didn't advertise).
	tlpDefaultMaxAckDelay = 25 * time.Millisecond

	// maxConsecutiveProbes — give up after this many back-to-back
	// probes with no ACK. The session-level stall detector and
	// probe-before-close take over from here.
	maxConsecutiveProbes = 3
)

// NewTLP constructs a TLP scheduler with the given initial SRTT. Pass 0
// for unknown — PTO will use the floor until the first SRTT update.
func NewTLP(initialSRTT time.Duration) *TLP {
	return &TLP{
		srtt:        initialSRTT,
		maxAckDelay: metrics.NewAsymmetricEWMA(0.25, 1.0/16, metrics.FromValue, float64(tlpDefaultMaxAckDelay)),
	}
}

// computePTO returns 2*SRTT + max_ack_delay, bounded by [floor, ceiling].
// Caller must hold mu.
//
// Overflow defence: if srtt is pathologically large (e.g. corrupt RTT
// measurement returning math.MaxInt64), 2*srtt overflows int64 and
// becomes negative — then +maxAckDelay may bring it positive again,
// surfacing as an undefined value relative to the bounds. Detect either
// negative or beyond-ceiling and clamp at the ceiling.
func (t *TLP) computePTO() time.Duration {
	if t.srtt > tlpPTOCeiling {
		return tlpPTOCeiling
	}
	pto := tlpPTOMultiplier*t.srtt + time.Duration(t.maxAckDelay.Value())
	if pto < 0 || pto > tlpPTOCeiling {
		return tlpPTOCeiling
	}
	if pto < tlpPTOFloor {
		return tlpPTOFloor
	}
	return pto
}

// UpdateSRTT refreshes the SRTT estimate and re-arms the timer if needed.
func (t *TLP) UpdateSRTT(srtt time.Duration) {
	if srtt <= 0 {
		return
	}
	t.mu.Lock()
	t.srtt = srtt
	t.mu.Unlock()
}

// SetMaxAckDelay replaces the current maxAckDelay estimate outright.
// Used at session-open to seed the EWMA BEFORE the first inbound
// CompositeACK arrives — without this, PTO uses the conservative 25ms
// default for the first RTT regardless of the path's actual ACK
// cadence, firing spurious TLPs on a sub-ms localhost path or
// under-firing on a multi-100ms long-haul.
//
// RFC 9002 §6.2 says the sender's PTO must include the peer's
// advertised max_ack_delay. The caller (NoiseSession.createStream)
// satisfies this by passing the peer-advertised value carried in the
// Noise handshake NodeInfo payload (crypto/identity.NodeInfo.
// MaxAckDelayUS) — the full handshake-capability exchange. When the
// peer didn't advertise (a NodeInfo without the field, the minimal
// encoding an over-conn substrate sends) the caller passes the
// receiver-side approximation max(ACKPolicy.MaxDelay,
// SRTT/4) as a fallback. UpdateMaxAckDelay's EWMA then takes over once
// CompositeACKs start flowing.
//
// Out-of-range values are clamped to [0, tlpPTOCeiling].
func (t *TLP) SetMaxAckDelay(d time.Duration) {
	if d < 0 {
		d = 0
	}
	if d > tlpPTOCeiling {
		d = tlpPTOCeiling
	}
	t.mu.Lock()
	t.maxAckDelay.Reset(float64(d))
	t.mu.Unlock()
}

// UpdateMaxAckDelay updates the peer's observed maximum ACK delay,
// learned from inbound CompositeACK frames' AckDelay field. RFC 9002
// §6.2 specifies that the sender's PTO calculation must include the
// peer's advertised max_ack_delay so the sender doesn't fire TLPs
// faster than the peer's actual ACK pacing.
//
// An EWMA over the peer's per-ACK AckDelay field — every CompositeACK
// already carries this value — keeps PTO adapting to the peer's real
// ACK cadence without changing the handshake wire format. Call this
// from the inbound CompositeACK handler in noise_dispatch.go.
//
// The EWMA biases toward the high-water-mark to be conservative:
// PTO that is slightly too long re-fires TLP later (acceptable);
// PTO that is too short fires spurious TLPs (RFC violation). Coefficients:
//   - rising:  alpha = 1/4 (track increases moderately quickly)
//   - falling: alpha = 1/16 (decay slowly so jitter doesn't reduce PTO)
//
// Caller passes the raw ackDelay value from the inbound CompositeACK
// (already in time.Duration units after the AckDelayGranularity decode).
// Out-of-range values are clamped to [0, tlpPTOCeiling].
func (t *TLP) UpdateMaxAckDelay(ackDelay time.Duration) {
	if ackDelay < 0 {
		ackDelay = 0
	}
	if ackDelay > tlpPTOCeiling {
		ackDelay = tlpPTOCeiling
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.maxAckDelay.Observe(float64(ackDelay))
}

// Arm schedules a TLP for `inFlightSince + PTO`. Called by the adapter
// each time a new data frame is sent (or the in-flight set otherwise
// changes such that the "tail" packet is younger). Idempotent — calling
// Arm with a later time replaces an earlier scheduled time.
//
// inFlightSince should be the XmitTime of the most recently transmitted
// in-flight packet. If there's no in-flight data, the caller passes
// time.Time{} which disarms the timer.
func (t *TLP) Arm(inFlightSince time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if inFlightSince.IsZero() {
		t.scheduledAt = time.Time{}
		return
	}
	t.scheduledAt = inFlightSince.Add(t.computePTO())
}

// Disarm clears any pending TLP. Called when in-flight transitions to
// empty (everything ACKed) or when the session is closing.
func (t *TLP) Disarm() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.scheduledAt = time.Time{}
	t.probePending = false
	t.pendingProbeSeq = 0
	t.consecutiveProbes = 0
}

// ShouldProbe reports whether the adapter should send a TLP probe right
// now. Returns true when:
//   - The TLP is armed (scheduledAt is set, i.e. there's data in flight),
//   - The scheduled PTO has elapsed (now >= scheduledAt),
//   - We haven't exhausted maxConsecutiveProbes (the session-level
//     stall detector — noise_reliability.go [STALL-DETECT] — handles
//     the fully black-holed case from there).
//
// NOTE: This deliberately does NOT gate on probePending. RFC 8985 §7.5
// and RFC 9002 §6.2.4 allow back-to-back probes (up to N) without an
// intervening ACK so that a single dropped probe doesn't permanently
// wedge the connection. A ShouldProbe gated on probePending would fire
// exactly one probe per stream and then, were that probe lost on the wire
// (the case a loss probe exists for), no later probe could fire and the
// stream would stay wedged. consecutiveProbes — incremented on every
// MarkProbeSent and capped at maxConsecutiveProbes — is the giving-up
// signal instead: after N consecutive un-ACKed probes the session stall
// path takes over.
//
// On true, the adapter selects which seq to probe (typically the
// largest in-flight seq, per RFC 8985 §7.4) and calls MarkProbeSent.
func (t *TLP) ShouldProbe(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.scheduledAt.IsZero() {
		return false
	}
	if t.consecutiveProbes >= maxConsecutiveProbes {
		return false
	}
	return !now.Before(t.scheduledAt)
}

// NextWakeup returns the wall-clock time at which ShouldProbe will next
// transition to true. Zero if disarmed or if we've exhausted
// maxConsecutiveProbes (session-level stall detector takes over).
// Like ShouldProbe, this does NOT gate on probePending — a re-arm with
// a new XmitTime is what schedules the next probe, and consecutiveProbes
// is the give-up signal.
func (t *TLP) NextWakeup() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.scheduledAt.IsZero() {
		return time.Time{}
	}
	if t.consecutiveProbes >= maxConsecutiveProbes {
		return time.Time{}
	}
	return t.scheduledAt
}

// MarkProbeSent records that a probe was just sent for seq. Stores the
// probe seq so MarkProbeAcked can recognise the returning ACK, and
// increments the consecutive-probe counter. After maxConsecutiveProbes
// without an intervening ACK, ShouldProbe stops firing and the session-
// level stall detector takes over (see noise_reliability.go
// [STALL-DETECT]).
//
// Does NOT block subsequent probes by itself — that's deliberate (see
// ShouldProbe's doc comment for the RFC rationale). The next probe is
// gated by scheduledAt (re-Arm'd by the adapter from the freshest
// in-flight XmitTime) and consecutiveProbes.
func (t *TLP) MarkProbeSent(seq uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.probePending = true
	t.pendingProbeSeq = seq
	t.consecutiveProbes++
}

// MarkProbeAcked records that an ACK arrived for the in-flight probe.
// Resets consecutiveProbes (we got a response, network is responsive)
// and clears the pending-probe state.
func (t *TLP) MarkProbeAcked() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.probePending = false
	t.pendingProbeSeq = 0
	t.consecutiveProbes = 0
}

// AnyAckReceived is called by the adapter for every ACK (not just probe
// ACKs) AND by STALL-DETECT's false-positive-recovery path (which has
// just proven the path is alive via session-level Pings — equivalent to
// an ACK from TLP's perspective). Resets every per-probe field so the
// state matches the invariant "no probe is currently in flight":
//
//   - consecutiveProbes back to 0 (re-enables ShouldProbe once the
//     adapter has hit maxConsecutiveProbes)
//   - probePending and pendingProbeSeq cleared so the diagnostic
//     snapshot stops reporting a phantom in-flight probe
//
// Without clearing probePending here, FLOW-DIAG emits the contradictory
// `probePending=true probes=0` after the false-positive recovery runs —
// harmless on the data plane (ShouldProbe doesn't gate on probePending
// per RFC 8985 §7.5) but breaks the operator-facing invariant.
func (t *TLP) AnyAckReceived() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.consecutiveProbes = 0
	t.probePending = false
	t.pendingProbeSeq = 0
}

// PendingProbeSeq returns (seq, true) if a probe is currently in flight,
// (0, false) otherwise. Used by the adapter to recognise the probe ACK.
func (t *TLP) PendingProbeSeq() (uint32, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pendingProbeSeq, t.probePending
}

// State exposes the current TLP state for diagnostic logging.
type TLPState struct {
	ScheduledAt       time.Time
	ProbePending      bool
	PendingProbeSeq   uint32
	ConsecutiveProbes int
	PTO               time.Duration
}

// Snapshot returns the current TLP state.
func (t *TLP) Snapshot() TLPState {
	t.mu.Lock()
	defer t.mu.Unlock()
	return TLPState{
		ScheduledAt:       t.scheduledAt,
		ProbePending:      t.probePending,
		PendingProbeSeq:   t.pendingProbeSeq,
		ConsecutiveProbes: t.consecutiveProbes,
		PTO:               t.computePTO(),
	}
}
