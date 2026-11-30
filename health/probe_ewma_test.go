/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */

package health

import (
	"reflect"
	"testing"

	"github.com/ORBTR/aether/metrics"
)

// TestTheMonitorsAveragesAreTheMetricsEWMA: probe loss and instability are kept
// with metrics.EWMA, aether's one moving average.
func TestTheMonitorsAveragesAreTheMetricsEWMA(t *testing.T) {
	want := reflect.TypeOf(metrics.EWMA{})
	for _, name := range []string{"probeLoss", "instability"} {
		f, ok := reflect.TypeOf((*Monitor)(nil)).Elem().FieldByName(name)
		if !ok || f.Type != want {
			t.Errorf("Monitor.%s is %v, want metrics.EWMA", name, f.Type)
		}
	}
}

// TestProbeLossMovesAnEighthOfTheWayPerProbe: each lost probe moves probe loss an
// eighth of the way to 1 and each answered one an eighth of the way to 0.
func TestProbeLossMovesAnEighthOfTheWayPerProbe(t *testing.T) {
	m := NewMonitor(0)
	m.RecordKeepaliveAnswer(1)
	if got := m.ProbeLoss(); got != 0.109375 {
		t.Fatalf("one lost, one answered: probe loss %v, want 0.109375", got)
	}
	m.RecordKeepaliveAnswer(0)
	if got := m.ProbeLoss(); got != 0.095703125 {
		t.Fatalf("then one answered: probe loss %v, want 0.095703125", got)
	}
}
