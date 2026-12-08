//go:build !js

/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package relay

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log"
	"net"
	"sync"
	"time"

	aether "github.com/ORBTR/aether"
)

var (
	ErrNoRelaysAvailable = errors.New("relay: no relays available")
	ErrAllDialsFailed    = errors.New("relay: all connection attempts failed")
)

// RelayInfo represents a discovered relay node.
type RelayInfo struct {
	NodeID    [32]byte // Relay node's Ed25519 public key
	Address   string   // Relay's UDP address
	PublicKey ed25519.PublicKey
	Region    string
	Latency   time.Duration
}

// ConnectionStrategy determines how to connect to a peer.
type ConnectionStrategy int

const (
	StrategyDirect    ConnectionStrategy = iota // Direct P2P connection
	StrategyHolePunch                           // UDP hole-punching via STUN
	StrategyRelay                               // Relay through intermediate node
)

// FallbackDialer provides automatic NAT traversal with relay fallback.
// It attempts direct connection, then hole-punching, then relay.
type FallbackDialer struct {
	mu          sync.RWMutex
	stunClient  aether.STUNClient // nil when none is composed: detectNATBehaviour reports aether.ErrSTUNNotComposed
	localNodeID [32]byte
	privateKey  ed25519.PrivateKey

	// Cached NAT classification; a classification with an unknown mapping is
	// never cached, so the next dial probes again.
	cachedNAT     aether.NATBehaviour
	natDetectedAt time.Time
	natCacheTTL   time.Duration
	// natDetectFailedAt negative-caches a failed STUN detection so a
	// blocked/down STUN server doesn't make every dial burn the full
	// detection timeout before falling through to strategy selection.
	natDetectFailedAt time.Time

	// Relay discovery function (the consumer injects it through
	// FallbackConfig.DiscoverRelays)
	discoverRelays func(ctx context.Context, preferRegion string) ([]RelayInfo, error)

	// Direct dial function (injected from VL1 transport)
	directDial func(ctx context.Context, addr string, nodeID [32]byte) (aether.Connection, error)

	// Connection timeout
	dialTimeout time.Duration

	// Metrics
	directAttempts  int64
	directSuccesses int64
	relayAttempts   int64
	relaySuccesses  int64
}

// FallbackConfig configures the fallback dialer.
type FallbackConfig struct {
	LocalNodeID    [32]byte
	PrivateKey     ed25519.PrivateKey
	STUNConfig     aether.STUNConfig
	NATCacheTTL    time.Duration
	DialTimeout    time.Duration
	DiscoverRelays func(ctx context.Context, preferRegion string) ([]RelayInfo, error)
	DirectDial     func(ctx context.Context, addr string, nodeID [32]byte) (aether.Connection, error)

	// STUN is the STUN client the host composes (nat.NewSTUNClient is one). When
	// it is nil the dialer builds one from STUNConfig through aether.NewSTUNClient,
	// which the linked nat package provides; with none linked it classifies no NAT
	// and Dial takes the path it takes when detection fails.
	STUN aether.STUNClient
}

// NewFallbackDialer creates a dialer with automatic relay fallback.
func NewFallbackDialer(cfg FallbackConfig) *FallbackDialer {
	if cfg.NATCacheTTL == 0 {
		cfg.NATCacheTTL = 5 * time.Minute
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 10 * time.Second
	}

	stunClient := cfg.STUN
	if stunClient == nil {
		stunClient, _ = aether.NewSTUNClient(cfg.STUNConfig)
	}
	return &FallbackDialer{
		stunClient:     stunClient,
		localNodeID:    cfg.LocalNodeID,
		privateKey:     cfg.PrivateKey,
		natCacheTTL:    cfg.NATCacheTTL,
		dialTimeout:    cfg.DialTimeout,
		discoverRelays: cfg.DiscoverRelays,
		directDial:     cfg.DirectDial,
	}
}

// Dial connects to a target, automatically falling back to relay if needed.
// Order of attempts:
// 1. Direct connection (unless the local NAT's mapping depends on the destination)
// 2. Relay connection (if direct fails or the mapping depends on the destination)
func (d *FallbackDialer) Dial(ctx context.Context, targetAddr string, targetNodeID [32]byte) (aether.Connection, error) {
	behaviour, err := d.detectNATBehaviour(ctx)
	if err != nil {
		dbgRelay.Printf("NAT classification failed: %v, trying direct then relay", err)
		log.Printf("[Relay Fallback] NAT classification failed: %v, trying direct then relay", err)
		behaviour = aether.NATBehaviour{}
	}

	strategy := d.chooseStrategy(behaviour)

	switch strategy {
	case StrategyDirect, StrategyHolePunch:
		// Try direct connection first
		session, err := d.tryDirectDial(ctx, targetAddr, targetNodeID)
		if err == nil {
			return session, nil
		}
		dbgRelay.Printf("Direct connection failed: %v, trying relay", err)
		log.Printf("[Relay Fallback] Direct connection failed: %v, trying relay", err)

		// Fall back to relay
		return d.tryRelayDial(ctx, targetAddr, targetNodeID)

	case StrategyRelay:
		// The mapping depends on the destination: a peer cannot reach the
		// reflexive address another server observed, so go straight to relay.
		dbgRelay.Printf("destination-dependent NAT mapping (%s), using relay", behaviour)
		log.Printf("[Relay Fallback] destination-dependent NAT mapping (%s), using relay", behaviour)
		return d.tryRelayDial(ctx, targetAddr, targetNodeID)
	}

	return nil, ErrAllDialsFailed
}

// detectNATBehaviour classifies the local NAT by RFC 5780's mapping and
// filtering tests (the STUN client's DetectNATBehaviour), caching a result whose
// mapping is known for natCacheTTL.
func (d *FallbackDialer) detectNATBehaviour(ctx context.Context) (aether.NATBehaviour, error) {
	d.mu.RLock()
	if d.cachedNAT.Mapping != aether.MappingUnknown && time.Since(d.natDetectedAt) < d.natCacheTTL {
		cached := d.cachedNAT
		d.mu.RUnlock()
		return cached, nil
	}
	// If detection failed recently, don't re-probe — proceed
	// immediately with an unknown classification (the caller falls through to
	// a direct+relay strategy) instead of burning another full 10s STUN timeout
	// on every dial while STUN is unreachable, which is exactly when relay
	// fallback matters most. Negative-cache window is 1/10 of the positive TTL.
	if !d.natDetectFailedAt.IsZero() && time.Since(d.natDetectFailedAt) < d.natCacheTTL/10 {
		d.mu.RUnlock()
		return aether.NATBehaviour{}, nil
	}
	d.mu.RUnlock()
	if d.stunClient == nil {
		return aether.NATBehaviour{}, aether.ErrSTUNNotComposed
	}

	// Create a temporary UDP connection for NAT detection
	localAddr, err := net.ResolveUDPAddr("udp", ":0")
	if err != nil {
		return aether.NATBehaviour{}, err
	}

	detectCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	behaviour, err := d.stunClient.DetectNATBehaviour(detectCtx, localAddr)
	if err != nil {
		d.mu.Lock()
		d.natDetectFailedAt = time.Now()
		d.mu.Unlock()
		return aether.NATBehaviour{}, err
	}

	d.mu.Lock()
	d.cachedNAT = behaviour
	d.natDetectedAt = time.Now()
	d.mu.Unlock()

	dbgRelay.Printf("Classified NAT: %s", behaviour)
	log.Printf("[Relay Fallback] Classified NAT: %s", behaviour)
	return behaviour, nil
}

// chooseStrategy selects the connection strategy from the NAT classification.
// A mapping that depends on the destination (address-dependent or
// address-and-port-dependent) gives each peer a different reflexive address,
// so a direct dial to the one a server observed is very unlikely to work:
// relay. Endpoint-independent mapping and filtering admit any peer: direct.
// Anything else, an unknown mapping included, tries a hole-punched direct dial
// and falls back to relay.
func (d *FallbackDialer) chooseStrategy(b aether.NATBehaviour) ConnectionStrategy {
	switch {
	case b.Mapping == aether.MappingAddressDependent, b.Mapping == aether.MappingAddressPortDependent:
		return StrategyRelay
	case b.Mapping == aether.MappingEndpointIndependent && b.Filtering == aether.FilteringEndpointIndependent:
		return StrategyDirect
	default:
		return StrategyHolePunch
	}
}

// tryDirectDial attempts a direct P2P connection.
func (d *FallbackDialer) tryDirectDial(ctx context.Context, targetAddr string, targetNodeID [32]byte) (aether.Connection, error) {
	if d.directDial == nil {
		return nil, errors.New("relay: direct dial function not configured")
	}

	d.mu.Lock()
	d.directAttempts++
	d.mu.Unlock()

	dialCtx, cancel := context.WithTimeout(ctx, d.dialTimeout)
	defer cancel()

	session, err := d.directDial(dialCtx, targetAddr, targetNodeID)
	if err != nil {
		return nil, err
	}

	d.mu.Lock()
	d.directSuccesses++
	d.mu.Unlock()

	return session, nil
}

// tryRelayDial connects through a relay node.
func (d *FallbackDialer) tryRelayDial(ctx context.Context, targetAddr string, targetNodeID [32]byte) (aether.Connection, error) {
	if d.discoverRelays == nil {
		return nil, errors.New("relay: relay discovery function not configured")
	}

	d.mu.Lock()
	d.relayAttempts++
	d.mu.Unlock()

	// Discover available relays
	relays, err := d.discoverRelays(ctx, "")
	if err != nil || len(relays) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, ErrNoRelaysAvailable
	}

	// Try each relay until one succeeds
	var lastErr error
	for _, relay := range relays {
		session, err := d.dialViaRelay(ctx, relay, targetNodeID)
		if err != nil {
			lastErr = err
			dbgRelay.Printf("Relay %s failed: %v", relay.Address, err)
			log.Printf("[Relay Fallback] Relay %s failed: %v", relay.Address, err)
			continue
		}

		d.mu.Lock()
		d.relaySuccesses++
		d.mu.Unlock()

		dbgRelay.Printf("Connected via relay %s", relay.Address)
		log.Printf("[Relay Fallback] Connected via relay %s", relay.Address)
		return session, nil
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrNoRelaysAvailable
}

// dialViaRelay establishes a relayed connection to the target.
func (d *FallbackDialer) dialViaRelay(ctx context.Context, relay RelayInfo, targetNodeID [32]byte) (aether.Connection, error) {
	// The ticket is self-signed with d.privateKey (NewRelayTicket, one hour).
	// TODO: have the relay issue the ticket after authorising this dialler
	// over an RPC to the relay node; RelayTicket.Verify checks the signature
	// against the relay's public key, so this self-signed ticket passes only
	// at a relay that holds d.privateKey.

	ticket, err := NewRelayTicket(
		d.privateKey,
		d.localNodeID,
		targetNodeID,
		1*time.Hour, // 1 hour validity
	)
	if err != nil {
		return nil, err
	}

	// Connect to relay using direct dial
	if d.directDial == nil {
		return nil, errors.New("relay: direct dial function not configured")
	}

	dialCtx, cancel := context.WithTimeout(ctx, d.dialTimeout)
	defer cancel()

	session, err := d.directDial(dialCtx, relay.Address, relay.NodeID)
	if err != nil {
		return nil, err
	}

	// Wrap session in relay session
	return NewRelayedSession(session, ticket, targetNodeID), nil
}

// Stats returns connection statistics.
func (d *FallbackDialer) Stats() (directAttempts, directSuccesses, relayAttempts, relaySuccesses int64) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.directAttempts, d.directSuccesses, d.relayAttempts, d.relaySuccesses
}

// RelayedSession wraps a session that goes through a relay.
type RelayedSession struct {
	underlying aether.Connection
	ticket     *RelayTicket
	targetID   [32]byte
}

// NewRelayedSession creates a new relayed session wrapper.
func NewRelayedSession(underlying aether.Connection, ticket *RelayTicket, targetID [32]byte) *RelayedSession {
	return &RelayedSession{
		underlying: underlying,
		ticket:     ticket,
		targetID:   targetID,
	}
}

// Send wraps data with relay header and sends through relay.
func (s *RelayedSession) Send(ctx context.Context, payload []byte) error {
	// Prepend relay header: [type:1][targetID:32][payload:...]
	relayData := make([]byte, 1+32+len(payload))
	relayData[0] = PacketTypeRelayData
	copy(relayData[1:33], s.targetID[:])
	copy(relayData[33:], payload)

	return s.underlying.Send(ctx, relayData)
}

// Receive reads data from relay and strips relay header.
func (s *RelayedSession) Receive(ctx context.Context) ([]byte, error) {
	data, err := s.underlying.Receive(ctx)
	if err != nil {
		return nil, err
	}

	// Strip relay header
	if len(data) < 33 {
		return nil, ErrInvalidPacket
	}
	if data[0] != PacketTypeRelayData {
		return nil, ErrInvalidPacket
	}

	return data[33:], nil
}

// Close closes the underlying session.
func (s *RelayedSession) Close() error {
	return s.underlying.Close()
}

// RemoteAddr returns the remote address (the relay's address).
func (s *RelayedSession) RemoteAddr() net.Addr {
	return s.underlying.RemoteAddr()
}

// RemoteNodeID returns the actual target node ID (not the relay).
func (s *RelayedSession) RemoteNodeID() aether.NodeID {
	// Derive the canonical NodeID (vl1_ + base32(sha256(pub)[:16])) from
	// the target's public key. A raw cast of the 32 key bytes would never
	// equal any real NodeID, so relayed sessions would be invisible to
	// dedup/lookup and trigger duplicate dials.
	id, err := aether.NewNodeID(ed25519.PublicKey(s.targetID[:]))
	if err != nil {
		return ""
	}
	return id
}

// IsRelayed returns true if this is a relayed session.
func (s *RelayedSession) IsRelayed() bool {
	return true
}

// Ticket returns the relay ticket used for this session.
func (s *RelayedSession) Ticket() *RelayTicket {
	return s.ticket
}

func (s *RelayedSession) NetConn() net.Conn         { return nil } // Relay doesn't expose raw net.Conn
func (s *RelayedSession) Protocol() aether.Protocol { return aether.ProtoUnknown }
func (s *RelayedSession) OnClose(fn func())         { /* Relay handles lifecycle */ }
