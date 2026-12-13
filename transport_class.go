/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package aether

import (
	"errors"
	"fmt"
)

// TransportClass classifies transports by their packet-level behavior. Its one
// per-class value is the frame ceiling DefaultsForClass gives, which
// adapter.MaxAppMessageBudget reads. Whether a session acknowledges and
// retransmits is its reliability profile's (Full on Noise, Lite on the
// natively reliable transports), not its class's.
type TransportClass uint8

const (
	// ClassRAW is for packet-oriented transports (UDP, QUIC): an MTU-safe
	// frame ceiling.
	ClassRAW TransportClass = 0

	// ClassSTREAM is for byte-stream transports dialled directly (TCP,
	// TCP+TLS): a large frame ceiling.
	ClassSTREAM TransportClass = 1

	// ClassPROXY is for proxy-buffered transports (WS, gRPC, and the TLS
	// bootstrap, an HTTPS upgrade through the same 443 edge as WS): a reduced
	// frame ceiling. How often a session on one probes is quality.Keepalive's
	// decision from the session's own round trips, as on every class.
	ClassPROXY TransportClass = 2
)

// String returns a human-readable class name.
func (c TransportClass) String() string {
	switch c {
	case ClassRAW:
		return "RAW"
	case ClassSTREAM:
		return "STREAM"
	case ClassPROXY:
		return "PROXY"
	default:
		return fmt.Sprintf("class(%d)", c)
	}
}

// ErrUnknownTransportClass is the refusal of a transport class outside
// ClassRAW, ClassSTREAM and ClassPROXY, and of a protocol that maps to none of
// them. Such a value has no frame ceiling: any ceiling given for it could exceed
// the frame of the path it actually rides, so DefaultsForClass and
// TransportClassForProtocol return this instead of a value.
var ErrUnknownTransportClass = errors.New("aether: unknown transport class")

// TransportClassForProtocol returns the transport class for a given protocol,
// or ErrUnknownTransportClass for a protocol outside the defined set.
func TransportClassForProtocol(proto Protocol) (TransportClass, error) {
	switch proto {
	case ProtoNoise, ProtoQUIC:
		return ClassRAW, nil
	case ProtoWebSocket, ProtoGRPC, ProtoTLS:
		return ClassPROXY, nil
	case ProtoTCP:
		return ClassSTREAM, nil
	default:
		return 0, fmt.Errorf("%w: protocol %v", ErrUnknownTransportClass, proto)
	}
}

// TransportClassDefaults holds per-class tuning parameters.
type TransportClassDefaults struct {
	MaxFrameSize int // maximum Aether frame payload
}

// DefaultsForClass returns the tuning parameters for a transport class, or
// ErrUnknownTransportClass for a class outside the defined set.
func DefaultsForClass(c TransportClass) (TransportClassDefaults, error) {
	switch c {
	case ClassRAW:
		return TransportClassDefaults{
			MaxFrameSize: 1400, // MTU-safe for UDP
		}, nil
	case ClassSTREAM:
		return TransportClassDefaults{
			MaxFrameSize: 65536, // TCP can handle large frames
		}, nil
	case ClassPROXY:
		return TransportClassDefaults{
			MaxFrameSize: 32768, // reduced — avoid proxy buffer overflow
		}, nil
	default:
		return TransportClassDefaults{}, fmt.Errorf("%w: %v", ErrUnknownTransportClass, c)
	}
}
