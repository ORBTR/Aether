//go:build !js

/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package relay

import (
	"context"
	"errors"
	"net"
	"testing"

	aether "github.com/ORBTR/aether"
)

// TestFallbackDialer_NoSTUNComposedClassifiesNoNAT: this package links no STUN
// implementation, so a dialer given no client classifies no NAT and says why,
// and Dial takes the path it takes when detection fails.
func TestFallbackDialer_NoSTUNComposedClassifiesNoNAT(t *testing.T) {
	d := NewFallbackDialer(FallbackConfig{STUNConfig: aether.DefaultSTUNConfig()})
	if b, err := d.detectNATBehaviour(context.Background()); !errors.Is(err, aether.ErrSTUNNotComposed) || b != (aether.NATBehaviour{}) {
		t.Fatalf("detectNATBehaviour: %v, %v; want the unknown classification and aether.ErrSTUNNotComposed", b, err)
	}
}

// behaviourSTUN is a STUN client whose DetectNATBehaviour reports a fixed
// classification and counts its calls.
type behaviourSTUN struct {
	b     aether.NATBehaviour
	err   error
	calls int
}

func (s *behaviourSTUN) Config() aether.STUNConfig { return aether.STUNConfig{Enabled: true} }
func (s *behaviourSTUN) DiscoverReflexiveAddr(context.Context, *net.UDPAddr) (*aether.ReflexiveAddress, error) {
	return nil, errors.New("not used by the dialer")
}
func (s *behaviourSTUN) DetectNATBehaviour(context.Context, *net.UDPAddr) (aether.NATBehaviour, error) {
	s.calls++
	return s.b, s.err
}
func (s *behaviourSTUN) BindingRequest() ([12]byte, []byte) { return [12]byte{}, nil }
func (s *behaviourSTUN) BindingResponse([]byte) ([12]byte, *aether.ReflexiveAddress, error) {
	return [12]byte{}, nil, errors.New("not used by the dialer")
}

// dialCounts runs one Dial through a dialer whose STUN client reports b and
// whose direct dial and relay discovery both fail, and returns how many times
// each was tried.
func dialCounts(t *testing.T, stun *behaviourSTUN) (direct, relays int) {
	t.Helper()
	d := NewFallbackDialer(FallbackConfig{
		STUN: stun,
		DirectDial: func(context.Context, string, [32]byte) (aether.Connection, error) {
			direct++
			return nil, errors.New("direct refused")
		},
		DiscoverRelays: func(context.Context, string) ([]RelayInfo, error) {
			relays++
			return nil, errors.New("no relays")
		},
	})
	if _, err := d.Dial(context.Background(), "192.0.2.1:9000", [32]byte{1}); err == nil {
		t.Fatal("Dial succeeded with every path refused")
	}
	return direct, relays
}

// TestFallbackDialer_DestinationDependentMappingGoesStraightToRelay: a mapping
// that changes with the destination never tries the direct dial.
func TestFallbackDialer_DestinationDependentMappingGoesStraightToRelay(t *testing.T) {
	for _, m := range []aether.MappingBehaviour{aether.MappingAddressDependent, aether.MappingAddressPortDependent} {
		direct, relays := dialCounts(t, &behaviourSTUN{b: aether.NATBehaviour{Mapping: m, Filtering: aether.FilteringAddressPortDependent}})
		if direct != 0 || relays != 1 {
			t.Errorf("mapping %s: direct dials %d, relay discoveries %d; want 0 and 1", m, direct, relays)
		}
	}
}

// TestFallbackDialer_EndpointIndependentMappingTriesDirectFirst: an
// endpoint-independent mapping, or one the probe could not classify, tries the
// direct dial and then the relay.
func TestFallbackDialer_EndpointIndependentMappingTriesDirectFirst(t *testing.T) {
	for _, s := range []*behaviourSTUN{
		{b: aether.NATBehaviour{Mapping: aether.MappingEndpointIndependent, Filtering: aether.FilteringEndpointIndependent}},
		{b: aether.NATBehaviour{Mapping: aether.MappingEndpointIndependent, Filtering: aether.FilteringAddressPortDependent}},
		{b: aether.NATBehaviour{}},
		{err: errors.New("stun unreachable")},
	} {
		direct, relays := dialCounts(t, s)
		if direct != 1 || relays != 1 {
			t.Errorf("%s (err %v): direct dials %d, relay discoveries %d; want 1 and 1", s.b, s.err, direct, relays)
		}
	}
}

// TestFallbackDialer_ChooseStrategy pins the classification each strategy needs.
func TestFallbackDialer_ChooseStrategy(t *testing.T) {
	d := NewFallbackDialer(FallbackConfig{})
	cases := []struct {
		b    aether.NATBehaviour
		want ConnectionStrategy
	}{
		{aether.NATBehaviour{Mapping: aether.MappingEndpointIndependent, Filtering: aether.FilteringEndpointIndependent}, StrategyDirect},
		{aether.NATBehaviour{Mapping: aether.MappingEndpointIndependent, Filtering: aether.FilteringAddressDependent}, StrategyHolePunch},
		{aether.NATBehaviour{Mapping: aether.MappingEndpointIndependent}, StrategyHolePunch},
		{aether.NATBehaviour{Mapping: aether.MappingAddressDependent, Filtering: aether.FilteringEndpointIndependent}, StrategyRelay},
		{aether.NATBehaviour{Mapping: aether.MappingAddressPortDependent}, StrategyRelay},
		{aether.NATBehaviour{}, StrategyHolePunch},
	}
	for _, c := range cases {
		if got := d.chooseStrategy(c.b); got != c.want {
			t.Errorf("chooseStrategy(%s) = %v, want %v", c.b, got, c.want)
		}
	}
}

// TestFallbackDialer_CachesAKnownClassification: a classification with a known
// mapping is reused for natCacheTTL, so a second dial runs no second probe.
func TestFallbackDialer_CachesAKnownClassification(t *testing.T) {
	s := &behaviourSTUN{b: aether.NATBehaviour{Mapping: aether.MappingAddressPortDependent, Filtering: aether.FilteringAddressPortDependent}}
	d := NewFallbackDialer(FallbackConfig{STUN: s})
	for i := 0; i < 2; i++ {
		if b, err := d.detectNATBehaviour(context.Background()); err != nil || b != s.b {
			t.Fatalf("detectNATBehaviour #%d: %v, %v; want %v", i+1, b, err, s.b)
		}
	}
	if s.calls != 1 {
		t.Fatalf("DetectNATBehaviour ran %d times over two classifications; want 1 (the second is cached)", s.calls)
	}
}
