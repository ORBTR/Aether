/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */

package metrics

import "math"

// Start is an EWMA's reset rule: where its value begins and what the first
// sample after NewEWMA or Reset does.
type Start uint8

const (
	// FromValue begins at the value NewEWMA or Reset gives; the first sample
	// moves it by the gain like every other.
	FromValue Start = iota
	// FromFirstSample makes the first sample after NewEWMA or Reset the value
	// outright, so an average with no history follows its first measurement
	// instead of creeping toward it from an arbitrary start.
	FromFirstSample
)

// EWMA is an exponentially weighted moving average: each sample moves the
// value toward itself by a gain in (0, 1], the rise gain for a sample above the
// value and the fall gain for one at or below it, so an average can climb fast
// and decay slowly. It holds no lock; its holder serialises Observe and Reset
// under its own. health.Monitor's probe loss and instability,
// congestion.TLP's max ACK delay, reliability.ObserveEngine's jitter and
// quality.Tracker's baseline RTT, reliability and stability are each one.
type EWMA struct {
	rise, fall float64
	start      Start
	value      float64
	primed     bool
}

// NewEWMA returns an average with one gain for both directions, beginning at
// initial under start. Like NewAsymmetricEWMA it panics on a gain outside
// (0, 1], where no history of samples gives a meaningful average.
func NewEWMA(gain float64, start Start, initial float64) EWMA {
	return NewAsymmetricEWMA(gain, gain, start, initial)
}

// NewAsymmetricEWMA returns an average that moves by rise toward a sample above
// its value and by fall toward one at or below it.
func NewAsymmetricEWMA(rise, fall float64, start Start, initial float64) EWMA {
	if !(rise > 0 && rise <= 1) || !(fall > 0 && fall <= 1) {
		panic("metrics: an EWMA gain must lie in (0, 1]")
	}
	return EWMA{rise: rise, fall: fall, start: start, value: initial}
}

// Observe folds x into the average and returns the new value. A NaN or
// infinite sample is ignored, so one bad reading cannot hold every later value.
func (e *EWMA) Observe(x float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return e.value
	}
	if e.start == FromFirstSample && !e.primed {
		e.value, e.primed = x, true
		return e.value
	}
	g := e.rise
	if x <= e.value {
		g = e.fall
	}
	e.value += g * (x - e.value)
	e.primed = true
	return e.value
}

// Value is the current average.
func (e *EWMA) Value() float64 { return e.value }

// Reset sets the value to v and forgets the samples before it, so under
// FromFirstSample the next sample replaces v.
func (e *EWMA) Reset(v float64) { e.value, e.primed = v, false }
