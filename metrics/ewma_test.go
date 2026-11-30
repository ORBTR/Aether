/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */

package metrics

import (
	"math"
	"testing"
)

func TestASampleMovesTheValueByTheGain(t *testing.T) {
	e := NewEWMA(0.125, FromValue, 0)
	if got := e.Observe(1); got != 0.125 {
		t.Fatalf("first sample: %v, want 0.125", got)
	}
	if got := e.Observe(1); got != 0.234375 {
		t.Fatalf("second sample: %v, want 0.234375", got)
	}
	if got := e.Value(); got != 0.234375 {
		t.Fatalf("Value %v, want the last Observe's 0.234375", got)
	}
}

func TestAnAsymmetricAverageRisesAndFallsAtItsOwnGains(t *testing.T) {
	e := NewAsymmetricEWMA(0.25, 1.0/16, FromValue, 100)
	if got := e.Observe(200); got != 125 {
		t.Fatalf("rising: %v, want 125 (a quarter of the way)", got)
	}
	if got := e.Observe(25); got != 118.75 {
		t.Fatalf("falling: %v, want 118.75 (a sixteenth of the way)", got)
	}
	if got := e.Observe(118.75); got != 118.75 {
		t.Fatalf("an equal sample moved the value to %v", got)
	}
}

func TestFromValueStartsAtTheInitialValue(t *testing.T) {
	e := NewEWMA(0.1, FromValue, 1)
	if got := e.Value(); got != 1 {
		t.Fatalf("before any sample: %v, want 1", got)
	}
	if got := e.Observe(0); math.Abs(got-0.9) > 1e-12 {
		t.Fatalf("first sample: %v, want 0.9", got)
	}
}

func TestFromFirstSampleTakesTheFirstSampleOutright(t *testing.T) {
	e := NewEWMA(0.05, FromFirstSample, 0)
	if got := e.Observe(80); got != 80 {
		t.Fatalf("first sample: %v, want 80", got)
	}
	if got := e.Observe(100); got != 81 {
		t.Fatalf("second sample: %v, want 81", got)
	}
	e.Reset(0)
	if got := e.Observe(40); got != 40 {
		t.Fatalf("first sample after Reset: %v, want 40", got)
	}
}

func TestResetUnderFromValueKeepsTheGain(t *testing.T) {
	e := NewEWMA(0.5, FromValue, 0)
	e.Observe(8)
	e.Reset(10)
	if got := e.Value(); got != 10 {
		t.Fatalf("after Reset: %v, want 10", got)
	}
	if got := e.Observe(20); got != 15 {
		t.Fatalf("after Reset under FromValue: %v, want 15", got)
	}
}

func TestANonFiniteSampleIsIgnored(t *testing.T) {
	e := NewEWMA(0.5, FromFirstSample, 0)
	for _, x := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if got := e.Observe(x); got != 0 {
			t.Fatalf("sample %v moved the value to %v", x, got)
		}
	}
	if got := e.Observe(6); got != 6 {
		t.Fatalf("the first finite sample: %v, want 6 outright", got)
	}
}

func TestAGainOutsideTheUnitIntervalPanics(t *testing.T) {
	for _, g := range []float64{0, -0.1, 1.5, math.NaN()} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("gain %v did not panic", g)
				}
			}()
			NewAsymmetricEWMA(0.5, g, FromValue, 0)
		}()
	}
	NewEWMA(1, FromValue, 0)
}
