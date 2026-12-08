/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package aether

import (
	"bytes"
	"testing"
)

// TestRendezvousCarriesMappingAndFiltering: a RENDEZVOUS payload is
// [TargetPeerID:8][ObservedIP:16][ObservedPort:2][Mapping:1][Filtering:1], and
// the observed peer's RFC 5780 pair survives an encode and decode.
func TestRendezvousCarriesMappingAndFiltering(t *testing.T) {
	p := RendezvousPayload{
		TargetPeerID: PeerID{1, 2, 3, 4, 5, 6, 7, 8},
		ObservedPort: 40000,
		NAT:          NATBehaviour{Mapping: MappingAddressPortDependent, Filtering: FilteringAddressDependent},
	}
	copy(p.ObservedIP[:], []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 7})
	raw := EncodeRendezvous(p)
	if len(raw) != RendezvousPayloadSize || RendezvousPayloadSize != 28 {
		t.Fatalf("encoded %d bytes, RendezvousPayloadSize %d; want 28", len(raw), RendezvousPayloadSize)
	}
	if raw[26] != byte(MappingAddressPortDependent) || raw[27] != byte(FilteringAddressDependent) {
		t.Fatalf("bytes 26 and 27 = %d, %d; want the mapping %d then the filtering %d",
			raw[26], raw[27], MappingAddressPortDependent, FilteringAddressDependent)
	}
	if got := DecodeRendezvous(raw); got != p {
		t.Fatalf("decoded %+v; want %+v", got, p)
	}
}

// TestRendezvousOutOfRangeAxisDecodesUnknown: a mapping or filtering byte
// outside RFC 5780's three behaviours decodes as unknown on that axis, and the
// other axis keeps its value.
func TestRendezvousOutOfRangeAxisDecodesUnknown(t *testing.T) {
	raw := make([]byte, RendezvousPayloadSize)
	raw[26], raw[27] = 9, byte(FilteringEndpointIndependent)
	if got := DecodeRendezvous(raw).NAT; got != (NATBehaviour{Filtering: FilteringEndpointIndependent}) {
		t.Fatalf("mapping byte 9 decoded as %s; want an unknown mapping beside endpoint-independent filtering", got)
	}
	raw[26], raw[27] = byte(MappingEndpointIndependent), 200
	if got := DecodeRendezvous(raw).NAT; got != (NATBehaviour{Mapping: MappingEndpointIndependent}) {
		t.Fatalf("filtering byte 200 decoded as %s; want endpoint-independent mapping beside an unknown filtering", got)
	}
}

// TestRendezvousShortPayloadDecodesZero: a payload shorter than the layout
// decodes to the zero payload.
func TestRendezvousShortPayloadDecodesZero(t *testing.T) {
	raw := bytes.Repeat([]byte{1}, RendezvousPayloadSize-1)
	if got := DecodeRendezvous(raw); got != (RendezvousPayload{}) {
		t.Fatalf("a %d-byte payload decoded as %+v; want the zero payload", len(raw), got)
	}
}
