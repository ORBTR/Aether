/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */

package quality

import (
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/ORBTR/aether/metrics"
)

// TestTheTrackersAveragesAreTheMetricsEWMA: the baseline RTT, reliability and
// score-change averages are kept with metrics.EWMA, aether's one moving average.
func TestTheTrackersAveragesAreTheMetricsEWMA(t *testing.T) {
	want := reflect.TypeOf(metrics.EWMA{})
	for _, name := range []string{"baselineRTT", "reliabilityEMA", "stabilitySmoothedDelta"} {
		f, ok := reflect.TypeOf((*trackerEntry)(nil)).Elem().FieldByName(name)
		if !ok || f.Type != want {
			t.Errorf("trackerEntry.%s is %v, want metrics.EWMA", name, f.Type)
		}
	}
}

// TestTheTrackersAveragesKeepTheirGains: the baseline takes its first RTT and then
// a twentieth of each gap; reliability starts at 1 and moves a tenth per close;
// stability is one minus a fifth of the first score change.
func TestTheTrackersAveragesKeepTheirGains(t *testing.T) {
	tr := NewTracker()
	defer tr.Close()
	tr.UpdateRTT("k", 80*time.Millisecond)
	if got := tr.BaselineRTT("k"); got != 80*time.Millisecond {
		t.Fatalf("first RTT: baseline %v, want 80ms", got)
	}
	tr.UpdateRTT("k", 100*time.Millisecond)
	if got := tr.BaselineRTT("k"); got != 81*time.Millisecond {
		t.Fatalf("second RTT: baseline %v, want 81ms", got)
	}
	tr.RecordClose("k", false)
	if got := tr.Reliability("k"); math.Abs(got-0.9) > 1e-12 {
		t.Fatalf("one failed close: reliability %v, want 0.9", got)
	}
	tr.RecordScore("k", 0.5)
	tr.RecordScore("k", 0.9)
	if got := tr.Stability("k"); math.Abs(got-0.92) > 1e-12 {
		t.Fatalf("a 0.4 score change: stability %v, want 0.92", got)
	}
}
