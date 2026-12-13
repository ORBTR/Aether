/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package aether

import "testing"

// Every defined protocol's name reads back as that protocol, so a reach record,
// directory row or address table that writes String's form is read as the
// transport that wrote it.
func TestProtocolNameReadsBackAsItsProtocol(t *testing.T) {
	want := map[Protocol]string{
		ProtoNoise: "noise", ProtoQUIC: "quic", ProtoWebSocket: "ws",
		ProtoGRPC: "grpc", ProtoTCP: "tcp", ProtoTLS: "tls",
	}
	for p, name := range want {
		if got := p.String(); got != name {
			t.Errorf("%d.String() = %q, want %q", p, got, name)
		}
		if got := ParseProtocol(name); got != p {
			t.Errorf("ParseProtocol(%q) = %v, want %v", name, got, p)
		}
	}
}

// The TLS bootstrap is its own transport: "tls" is ProtoTLS, never ProtoTCP. It
// rides the same 443 edge as WebSocket, so it takes the proxy class and
// WebSocket's frame size, and grade C's capability set (reliable, ordered,
// encrypted, no native mux).
func TestTLSBootstrapIsItsOwnProtocol(t *testing.T) {
	p := ParseProtocol("tls")
	if p != ProtoTLS || p == ProtoTCP {
		t.Fatalf(`ParseProtocol("tls") = %v, want ProtoTLS`, p)
	}
	if c, err := TransportClassForProtocol(ProtoTLS); err != nil || c != ClassPROXY {
		t.Errorf("TransportClassForProtocol(ProtoTLS) = %v, %v; want PROXY", c, err)
	}
	if got, ws := TransportCapabilitiesForProtocol(ProtoTLS).MaxMTU, TransportCapabilitiesForProtocol(ProtoWebSocket).MaxMTU; got != ws {
		t.Errorf("ProtoTLS MaxMTU = %d, want WebSocket's %d", got, ws)
	}
	caps := CapabilitiesForProtocol(ProtoTLS)
	for _, need := range []Capabilities{CapNativeReliability, CapNativeOrdering, CapNativeEncryption} {
		if caps&need == 0 {
			t.Errorf("CapabilitiesForProtocol(ProtoTLS) lacks %v", need)
		}
	}
	if caps&CapNativeMux != 0 {
		t.Error("CapabilitiesForProtocol(ProtoTLS) claims native mux")
	}
	if CapabilitiesForConnection(ProtoTLS, false) != caps {
		t.Error("CapabilitiesForConnection(ProtoTLS, false) strips what a TLS conn always has")
	}
}

// A spelling String does not write is refused, so no reader can map a second
// name onto a transport.
func TestProtocolSpellingOutsideTheVocabularyIsRefused(t *testing.T) {
	for _, s := range []string{"", "vl1", "noise-udp", "udp", "websocket", "wss", "http", "https", "gossip-tls", "TLS", "Noise"} {
		if got := ParseProtocol(s); got != ProtoUnknown {
			t.Errorf("ParseProtocol(%q) = %v, want ProtoUnknown", s, got)
		}
	}
}
