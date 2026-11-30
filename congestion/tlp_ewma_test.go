/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */

package congestion

import (
	"reflect"
	"testing"
	"time"

	"github.com/ORBTR/aether/metrics"
)

// TestMaxAckDelayIsTheMetricsEWMA: the max ACK delay estimate is kept with
// metrics.EWMA, aether's one moving average.
func TestMaxAckDelayIsTheMetricsEWMA(t *testing.T) {
	f, ok := reflect.TypeOf((*TLP)(nil)).Elem().FieldByName("maxAckDelay")
	if !ok || f.Type != reflect.TypeOf(metrics.EWMA{}) {
		t.Fatalf("TLP.maxAckDelay is %v, want metrics.EWMA", f.Type)
	}
}

// TestMaxAckDelayRisesByAQuarterAndFallsByASixteenth: SetMaxAckDelay replaces the
// estimate, and each ACK's delay moves it a quarter of the way up or a sixteenth
// of the way down.
func TestMaxAckDelayRisesByAQuarterAndFallsByASixteenth(t *testing.T) {
	tl := NewTLP(0)
	tl.SetMaxAckDelay(100 * time.Millisecond)
	if got := time.Duration(tl.maxAckDelay.Value()); got != 100*time.Millisecond {
		t.Fatalf("after SetMaxAckDelay: %v, want 100ms", got)
	}
	tl.UpdateMaxAckDelay(200 * time.Millisecond)
	if got := time.Duration(tl.maxAckDelay.Value()); got != 125*time.Millisecond {
		t.Fatalf("rising: %v, want 125ms", got)
	}
	tl.UpdateMaxAckDelay(25 * time.Millisecond)
	if got := time.Duration(tl.maxAckDelay.Value()); got != 118750*time.Microsecond {
		t.Fatalf("falling: %v, want 118.75ms", got)
	}
}
