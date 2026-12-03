/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package adapter

import (
	"errors"
	"testing"

	"github.com/ORBTR/aether"
)

// The three class budgets are the class frame size minus the fixed 67-byte
// per-frame overhead (the full frame header of 51, discriminator and header, plus
// the AEAD tag of 16) that MSSToMaxPayload owns, so a frame carrying a budget-sized
// message, sealed, is exactly the class frame size. A caller binds each encoded
// message to these so a valid message never fragments; if any class frame size,
// the frame header, or the AEAD tag width changes, these pins fail here before a
// consumer ships a budget that no longer fits one frame.
func TestMaxAppMessageBudgetPinsPerClass(t *testing.T) {
	for _, tc := range []struct {
		class aether.TransportClass
		want  int
	}{
		{aether.ClassRAW, 1333},     // 1400 - 67
		{aether.ClassPROXY, 32701},  // 32768 - 67
		{aether.ClassSTREAM, 65469}, // 65536 - 67
	} {
		if got := classBudget(t, tc.class); got != tc.want {
			t.Errorf("MaxAppMessageBudget(%v) = %d, want %d — a class frame size, the "+
				"Aether header, or the AEAD tag width moved and a caller would now emit "+
				"a message the frame cannot carry", tc.class, got, tc.want)
		}
	}
}

// classBudget is MaxAppMessageBudget for a defined class, failing the test if it
// refuses one.
func classBudget(t testing.TB, class aether.TransportClass) int {
	t.Helper()
	budget, err := MaxAppMessageBudget(class)
	if err != nil {
		t.Fatalf("MaxAppMessageBudget(%v): %v", class, err)
	}
	return budget
}

// A class outside RAW, STREAM and PROXY has no budget: MaxAppMessageBudget refuses
// it with aether.ErrUnknownTransportClass and a zero budget, never the ClassSTREAM
// budget (65469), which exceeds the ClassRAW frame an unknown value may ride.
func TestMaxAppMessageBudgetRefusesAnUnknownClass(t *testing.T) {
	unknown := aether.TransportClass(250) // outside the defined RAW/STREAM/PROXY set
	got, err := MaxAppMessageBudget(unknown)
	if !errors.Is(err, aether.ErrUnknownTransportClass) {
		t.Fatalf("MaxAppMessageBudget(unknown class) err = %v, want aether.ErrUnknownTransportClass", err)
	}
	if got != 0 {
		t.Errorf("MaxAppMessageBudget(unknown class) = %d with its refusal, want 0", got)
	}
}

// The ClassRAW budget is the smallest of the three and is the ceiling a caller
// compares against on the preferred path. It is an INCLUSIVE ceiling: a message
// of exactly the budget is admissible, one byte more is not. This pins the
// boundary so a caller's `encoded <= budget` comparison admits 1333 and rejects
// 1334.
func TestClassRAWBudgetBoundaryIsInclusive(t *testing.T) {
	budget := classBudget(t, aether.ClassRAW)
	if budget != 1333 {
		t.Fatalf("ClassRAW budget = %d, want 1333", budget)
	}
	if budget < 1333 {
		t.Error("a 1333-byte encoded message must be admissible at the ClassRAW budget")
	}
	if 1334 <= budget {
		t.Error("a 1334-byte encoded message must exceed the ClassRAW budget")
	}
}
