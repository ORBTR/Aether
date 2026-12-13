/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package aether

import (
	"io"
	"net"
	"time"

	"github.com/ORBTR/aether/flow"
)

// NodeID identifies a node in the mesh.
type NodeID string

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Protocol — Transport Protocol Identifier
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

// Protocol identifies the transport protocol as a strongly-typed enum.
type Protocol uint8

const (
	ProtoUnknown   Protocol = 0
	ProtoNoise     Protocol = 1 // Noise-UDP: direct encrypted UDP
	ProtoQUIC      Protocol = 2 // QUIC: reliable UDP with multiplexing
	ProtoWebSocket Protocol = 3 // WebSocket: HTTP upgrade, proxy-compatible
	ProtoGRPC      Protocol = 4 // gRPC: HTTP/2 with native reliability and mux
	ProtoTCP       Protocol = 5 // TCP: reliable stream (the TCP adapter over a dialled TCP or TCP+TLS conn)
	ProtoTLS       Protocol = 6 // TLS bootstrap: an HTTPS request on 443 upgraded and hijacked into a mesh session
)

func (p Protocol) String() string {
	switch p {
	case ProtoNoise:
		return "noise"
	case ProtoQUIC:
		return "quic"
	case ProtoWebSocket:
		return "ws"
	case ProtoGRPC:
		return "grpc"
	case ProtoTCP:
		return "tcp"
	case ProtoTLS:
		return "tls"
	default:
		return "unknown"
	}
}

// ParseProtocol reads the name String writes for a protocol, the one transport
// vocabulary every reach record, directory row and address table carries.
// Every other spelling, an empty one included, is ProtoUnknown, which callers
// refuse: a second name for a transport would let two records naming the same
// path disagree on its grade, class and dial.
func ParseProtocol(s string) Protocol {
	switch s {
	case "noise":
		return ProtoNoise
	case "quic":
		return ProtoQUIC
	case "ws":
		return ProtoWebSocket
	case "grpc":
		return ProtoGRPC
	case "tcp":
		return ProtoTCP
	case "tls":
		return ProtoTLS
	default:
		return ProtoUnknown
	}
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Transport Capabilities
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

// TransportCapabilities describes what a transport connection can do.
// Consumers derive their own quality models from these capabilities.
type TransportCapabilities struct {
	NativeReliability bool // TCP/QUIC/WS = true, raw UDP = false
	NativeOrdering    bool // TCP/QUIC = true, UDP = false
	NativeEncryption  bool // Noise/TLS/QUIC = true, plain = false
	NativeMux         bool // QUIC = true (native streams), others = false
	MaxMTU            int  // UDP = 1400, TCP = 65536, WS = 32768
	Bidirectional     bool // all current transports = true
	SupportsResume    bool // Noise (with tickets) = true
	SupportsMultipath bool // Multiple concurrent paths to same peer
}

// TransportCapabilitiesForProtocol returns the known capabilities for a protocol.
func TransportCapabilitiesForProtocol(proto Protocol) TransportCapabilities {
	switch proto {
	case ProtoNoise:
		return TransportCapabilities{
			NativeEncryption: true,
			MaxMTU:           1400,
			Bidirectional:    true,
			SupportsResume:   true,
		}
	case ProtoQUIC:
		return TransportCapabilities{
			NativeReliability: true,
			NativeOrdering:    true,
			NativeEncryption:  true,
			NativeMux:         true,
			MaxMTU:            65536,
			Bidirectional:     true,
		}
	case ProtoWebSocket, ProtoTLS:
		return TransportCapabilities{
			NativeReliability: true,
			NativeOrdering:    true,
			NativeEncryption:  true, // wss://, or the bootstrap's https://
			MaxMTU:            32768,
			Bidirectional:     true,
		}
	case ProtoTCP:
		return TransportCapabilities{
			NativeReliability: true,
			NativeOrdering:    true,
			NativeEncryption:  true, // TLS
			MaxMTU:            65536,
			Bidirectional:     true,
		}
	case ProtoGRPC:
		return TransportCapabilities{
			NativeReliability: true,
			NativeOrdering:    true,
			NativeEncryption:  true,
			NativeMux:         true,
			MaxMTU:            65536,
			Bidirectional:     true,
		}
	default:
		return TransportCapabilities{Bidirectional: true}
	}
}

// Capabilities returns the transport capabilities for this protocol.
func (p Protocol) Capabilities() TransportCapabilities {
	return TransportCapabilitiesForProtocol(p)
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Session Options
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

// SessionOptions configures per-session feature flags. Passed when creating
// adapter sessions. Each session
// carries its own options, making Aether testable and multi-instance safe.
type SessionOptions struct {
	FEC            bool   // enable forward error correction (default: true for Noise)
	Compression    bool   // enable per-frame compression (default: true)
	Encryption     bool   // enable per-frame AEAD (default: true)
	Scheduler      bool   // enable WFQ priority scheduler (default: true)
	HeaderComp     bool   // enable short headers (default: true)
	FrameLogging   bool   // log every frame for debugging (default: false)
	MaxBandwidth   int64  // per-peer bytes/sec cap, 0 = unlimited
	CongestionAlgo string // "cubic" or "bbr" (default: "cubic")

	// MaxConcurrentStreams caps the number of streams the remote peer can
	// open against this session. Once reached, the adapter replies to
	// further OPEN frames with RESET(ResetRefused) and counts the refusal
	// (streamRefused). Protects against memory exhaustion from
	// stream-flood attacks.
	// 0 = use DefaultMaxConcurrentStreams.
	MaxConcurrentStreams int

	// MaxFECGroups caps each stream's FEC decoder's in-flight group count: a
	// repair past it evicts the oldest (reliability.RepairDecoder), and the
	// decoder's byte budget holds it to less on large frames. Protects
	// against unbounded memory growth from FEC_REPAIR flooding with unique
	// GroupIDs.
	// 0 = use DefaultMaxFECGroups.
	MaxFECGroups int

	// SessionIdleTimeout is the deadline after which a session with no
	// inbound activity is reaped. Guards against resource leaks from
	// black-holed paths and slow-drip attackers that establish sessions
	// but never send data.
	// 0 = use DefaultSessionIdleTimeout.
	SessionIdleTimeout time.Duration

	// SessionStallThreshold is the deadline after which a session that
	// has in-flight data but no ACK progress on any stream is declared
	// "stuck" and closed with ErrSessionStuck. The connection manager is
	// expected to treat this as a signal to fall back to the next
	// protocol grade (Noise-UDP → QUIC → WebSocket → gRPC → TLS) rather
	// than thrash on a black-holed path — typical on cross-region UDP
	// with asymmetric packet loss where even periodic WINDOW_UPDATE
	// re-emission can't recover the stream.
	//
	// 0 = use DefaultSessionStallThreshold. Set to a negative value to
	// disable stall detection entirely.
	SessionStallThreshold time.Duration

	// SessionWarmupGrace extends SessionStallThreshold for a session's
	// initial lifetime window. While time.Since(session.createdAt) is
	// less than SessionWarmupGrace, the effective stall threshold is
	// 2 × SessionStallThreshold. Designed to give freshly-installed
	// sessions a chance to demonstrate stability under traffic before
	// the stall detector can declare them stuck.
	//
	// Specifically targets the gossip-migration race: when a higher-
	// grade session (e.g. noise-udp upgraded from a WS bootstrap)
	// becomes the dispatch primary, dispatch traffic shifts onto it
	// while gossip-initiator dedup may still be migrating. During
	// that brief window the session has dispatch in-flight but the
	// gossip side hasn't started pumping ACK-bearing traffic yet, so
	// a single packet-loss burst that would normally be transient
	// can trip the stall detector and reap the session before it
	// proves itself. The 60 s default covers the gossip-migration
	// window plus the proving-window grace the upper layer enforces.
	//
	// 0 = use DefaultSessionWarmupGrace. Set to a negative value to
	// disable warmup grace (immediate stall threshold from t=0).
	SessionWarmupGrace time.Duration

	// WireVersions are the application's entries of the wire version offer
	// a byte-stream session (TCPSession, which serves TCP, WebSocket, gRPC and
	// QUIC streams) sends in its preface, beside aether's own
	// (LocalWireVersions). A Noise session negotiates in its handshake
	// instead, from NoiseTransportConfig or the over-conn configs, and does
	// not read this field.
	WireVersions WireVersions

	// ClaimedStreams are the stream IDs this session's consumers take only by
	// AcceptStreamByID, for the session's life: the NoiseSession's and the
	// TCPSession's acceptor (StreamAcceptorConfig.Claimed) holds a stream of such
	// an ID for its claimant however late the claimant arms, never hands it to
	// AcceptStream, and refuses it with RESET(ResetRefused) once
	// MaxByIDBacklogPerStream of its ID wait unclaimed. A consumer that arms a
	// claim while an AcceptStream loop runs names its ID here, or the loop can
	// take the stream first. Empty leaves every ID to the backlog grace and the
	// FIFO.
	ClaimedStreams []uint64

	// SessionLifetimeStreams are the stream IDs this session carries for its whole
	// life: a channel one side opens once per session and both sides hold until the
	// session ends, as against a stream opened per call. The session's stream GC
	// (NewSessionStreamGC) never resets one of them for being idle, whichever side
	// opened it, so a caught-up channel that carries no frame for longer than
	// StreamIdleTimeout stays open; every other ID at or above StreamGCExemptBelow is
	// still reset once idle. The composer reads the IDs from the stream-ID registry
	// both ends share, and both ends name the same ones: an end that leaves an ID out
	// resets that channel under the other end's open consumer. Empty holds no ID
	// past its idle timeout.
	SessionLifetimeStreams []uint64

	// StreamIdleTimeout is how long a stream of this session may carry no frame
	// before its stream GC resets it with RESET(ResetTimeout); the GC sweeps at most
	// half of it apart, so an idle stream is reset within one and a half times it.
	// 0 = use DefaultStreamIdleTimeout.
	StreamIdleTimeout time.Duration
}

// DefaultMaxConcurrentStreams is the default per-session stream cap for
// Noise-UDP sessions, the bounds profile's (flow.CurrentBounds). The byte-stream
// adapters' own default is adapter.DefaultTCPMaxConcurrentStreams.
const DefaultMaxConcurrentStreams = flow.DefaultStreamCap

// DefaultMaxFECGroups is the default in-flight FEC decoder group budget.
const DefaultMaxFECGroups = 256

// DefaultSessionIdleTimeout is the deadline after which an inactive
// session is closed. Matches the default stream idle timeout but is
// enforced at the session level so the connection's goroutines are
// reclaimed, not just individual streams.
const DefaultSessionIdleTimeout = 5 * time.Minute

// DefaultSessionStallThreshold is the deadline after which a session
// that has data in-flight but no ACK progress on any stream is
// declared stuck. Tuned to be comfortably larger than the worst
// expected cross-region RTT × retransmit cycle (5-10 s observed) plus
// the periodic WINDOW_UPDATE re-emission interval (2 s).
//
// Sized at 120 s so the keepalive layer declares a one-way-quiet
// session dead first. Its retry budget on a new session is
// quality.Keepalive's 5 probes × 5 s warmup floor + 4 × 1 s gaps = 29 s
// to the first declared death, and a threshold inside that budget would
// have the stall detector close a new noise-UDP session whose first ping
// went one-way before keepalive could escalate to fallback. The stall
// detector stays as a backstop for paths the keepalive declared healthy
// but where streams have wedged, and its probe-before-close
// (NoiseSession.probeStalled) runs on the same plan.
const DefaultSessionStallThreshold = 120 * time.Second

// DefaultSessionWarmupGrace is the initial-lifetime window during
// which the stall detector uses 2× SessionStallThreshold. Covers the
// gossip-initiator-dedup migration race that follows a transport
// upgrade — see SessionOptions.SessionWarmupGrace for the full
// rationale.
const DefaultSessionWarmupGrace = 60 * time.Second

// DefaultSessionOptions returns production-safe defaults. Call this
// and then override individual fields to customise — e.g.
//
//	opts := aether.DefaultSessionOptions()
//	opts.FEC = false
//	opts.SessionIdleTimeout = 10 * time.Minute
//	sess := adapter.NewNoiseSession(conn, local, remote, opts)
//
// Adapters that accept SessionOptions normalize numeric zero-values via
// NormalizeSessionOptions — if you only need tweaks to numeric fields,
// a bare `SessionOptions{}` with your overrides also works, but bool
// defaults are NOT inferred (that would conflict with "explicit false
// to disable"). Start from DefaultSessionOptions() when in doubt.
func DefaultSessionOptions() SessionOptions {
	return SessionOptions{
		FEC:                  true,
		Compression:          true,
		Encryption:           true,
		Scheduler:            true,
		HeaderComp:           true,
		CongestionAlgo:       "cubic",
		MaxConcurrentStreams: DefaultMaxConcurrentStreams,
		MaxFECGroups:         DefaultMaxFECGroups,
	}
}

// NormalizeSessionOptions fills numeric / string zero-values with their
// documented defaults, returning a copy of opts. Boolean fields are
// passed through unchanged — Go's zero-value semantics can't distinguish
// "unset" from "explicitly false" for bools, so callers who want full
// defaults should start from DefaultSessionOptions().
//
// Fields normalised:
//
//   - MaxConcurrentStreams   : 0 → DefaultMaxConcurrentStreams
//   - MaxFECGroups           : 0 → DefaultMaxFECGroups
//   - SessionIdleTimeout     : 0 → DefaultSessionIdleTimeout
//   - CongestionAlgo         : "" → "cubic"
//
// Adapters call this at construction so a bare `SessionOptions{}` still
// gets sane caps + timeouts even when the caller doesn't care about
// those fields.
func NormalizeSessionOptions(opts SessionOptions) SessionOptions {
	if opts.MaxConcurrentStreams <= 0 {
		opts.MaxConcurrentStreams = DefaultMaxConcurrentStreams
	}
	if opts.MaxFECGroups <= 0 {
		opts.MaxFECGroups = DefaultMaxFECGroups
	}
	if opts.SessionIdleTimeout <= 0 {
		opts.SessionIdleTimeout = DefaultSessionIdleTimeout
	}
	// SessionStallThreshold: only normalise zero (unset). Negative means
	// "explicitly disabled" and is passed through untouched so callers
	// can opt out of stall detection entirely.
	if opts.SessionStallThreshold == 0 {
		opts.SessionStallThreshold = DefaultSessionStallThreshold
	}
	// SessionWarmupGrace: same zero-vs-negative semantics — zero means
	// "use default", negative means "no warmup grace, full threshold
	// from t=0".
	if opts.SessionWarmupGrace == 0 {
		opts.SessionWarmupGrace = DefaultSessionWarmupGrace
	}
	if opts.CongestionAlgo == "" {
		opts.CongestionAlgo = "cubic"
	}
	return opts
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Session Types
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

// IncomingSession represents a new incoming connection.
type IncomingSession struct {
	Session  Connection
	Reader   io.Reader
	Writer   io.Writer
	Metadata map[string]string // application-level metadata
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// STUN/NAT Types (NATBehaviour, the RFC 5780 classification, is in stun_client.go)
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

// ReflexiveAddress represents a public IP:port mapping discovered via STUN.
//
// NAT is what one binding can show of the RFC 5780 classification: when the
// reflexive address is the local one there is no NAT on the path, so mapping and
// filtering are both endpoint-independent; otherwise both stay unknown, and a
// caller that needs them runs DetectNATBehaviour's tests against two servers.
type ReflexiveAddress struct {
	IP         net.IP        // Public IP visible to STUN server
	Port       int           // Public port visible to STUN server
	LocalAddr  *net.UDPAddr  // Local bind address used
	NAT        NATBehaviour  // What this binding shows of the NAT's mapping and filtering
	Discovered time.Time     // When this mapping was discovered
	TTL        time.Duration // How long this mapping is expected to be valid
}

// STUNConfig configures STUN NAT detection behavior
type STUNConfig struct {
	Enabled       bool          // Enable STUN NAT detection
	Servers       []string      // STUN server addresses (e.g., "stun.l.google.com:19302")
	Timeout       time.Duration // Timeout for STUN requests
	RetryInterval time.Duration // How often to retry failed STUN requests
	CacheTTL      time.Duration // How long to cache reflexive addresses
}

// DefaultSTUNConfig returns sensible defaults for STUN configuration
func DefaultSTUNConfig() STUNConfig {
	return STUNConfig{
		Enabled: true,
		Servers: []string{
			"stun.l.google.com:19302",
			"stun1.l.google.com:19302",
			"stun2.l.google.com:19302",
		},
		Timeout:       5 * time.Second,
		RetryInterval: 30 * time.Second,
		CacheTTL:      5 * time.Minute,
	}
}

// ScopeID scopes sessions to a namespace. Used for namespace isolation.
type ScopeID string
