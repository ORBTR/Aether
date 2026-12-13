/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package aether

import (
	"errors"
	"testing"
)

// Each defined class has its frame ceiling; a value outside RAW, STREAM and PROXY
// is refused with ErrUnknownTransportClass and zero defaults, never ClassSTREAM's
// 65536-byte frame, which exceeds the frame of a ClassRAW path an unknown value
// may ride.
func TestDefaultsForClassRefusesAnUnknownClass(t *testing.T) {
	for _, tc := range []struct {
		class TransportClass
		want  int
	}{
		{ClassRAW, 1400},
		{ClassSTREAM, 65536},
		{ClassPROXY, 32768},
	} {
		d, err := DefaultsForClass(tc.class)
		if err != nil || d.MaxFrameSize != tc.want {
			t.Errorf("DefaultsForClass(%v) = %d, %v; want %d, nil", tc.class, d.MaxFrameSize, err, tc.want)
		}
	}
	for _, unknown := range []TransportClass{3, 250} {
		d, err := DefaultsForClass(unknown)
		if !errors.Is(err, ErrUnknownTransportClass) {
			t.Errorf("DefaultsForClass(%v) err = %v, want ErrUnknownTransportClass", unknown, err)
		}
		if d != (TransportClassDefaults{}) {
			t.Errorf("DefaultsForClass(%v) = %+v with its refusal, want zero defaults", unknown, d)
		}
	}
}

// Every defined protocol maps to its class; ProtoUnknown and a value past the
// defined set map to none and are refused, so no caller reads a frame ceiling
// for a protocol that has no class.
func TestTransportClassForProtocolRefusesAnUnknownProtocol(t *testing.T) {
	for proto, want := range map[Protocol]TransportClass{
		ProtoNoise:     ClassRAW,
		ProtoQUIC:      ClassRAW,
		ProtoWebSocket: ClassPROXY,
		ProtoGRPC:      ClassPROXY,
		ProtoTCP:       ClassSTREAM,
		ProtoTLS:       ClassPROXY,
	} {
		got, err := TransportClassForProtocol(proto)
		if err != nil || got != want {
			t.Errorf("TransportClassForProtocol(%v) = %v, %v; want %v, nil", proto, got, err, want)
		}
	}
	for _, unknown := range []Protocol{ProtoUnknown, 200} {
		if _, err := TransportClassForProtocol(unknown); !errors.Is(err, ErrUnknownTransportClass) {
			t.Errorf("TransportClassForProtocol(%v) err = %v, want ErrUnknownTransportClass", unknown, err)
		}
	}
}
