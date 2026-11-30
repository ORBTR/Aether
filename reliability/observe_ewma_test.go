/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */

package reliability

import (
	"reflect"
	"testing"
	"time"

	"github.com/ORBTR/aether/metrics"
)

// TestJitterIsTheMetricsEWMA: the inter-arrival jitter is kept with metrics.EWMA,
// aether's one moving average.
func TestJitterIsTheMetricsEWMA(t *testing.T) {
	f, ok := reflect.TypeOf((*ObserveEngine)(nil)).Elem().FieldByName("jitter")
	if !ok || f.Type != reflect.TypeOf(metrics.EWMA{}) {
		t.Fatalf("ObserveEngine.jitter is %v, want metrics.EWMA", f.Type)
	}
}

// TestJitterMovesASixteenthOfEachSpacingChange: a change of 2200 µs in the
// inter-arrival spacing moves the jitter from 0 to 137 µs, a sixteenth.
func TestJitterMovesASixteenthOfEachSpacingChange(t *testing.T) {
	o := NewObserveEngine()
	t0 := time.Unix(1_000_000, 0)
	o.RecordReceive(0, 100, t0)
	o.RecordReceive(1, 100, t0.Add(1000*time.Microsecond))
	o.RecordReceive(2, 100, t0.Add(2000*time.Microsecond))
	if got := o.Metrics().JitterUs; got != 0 {
		t.Fatalf("steady spacing: jitter %d µs, want 0", got)
	}
	o.RecordReceive(3, 100, t0.Add(5200*time.Microsecond))
	if got := o.Metrics().JitterUs; got != 137 {
		t.Fatalf("a 2200 µs spacing change: jitter %d µs, want 137", got)
	}
}
