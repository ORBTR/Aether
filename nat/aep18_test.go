/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package nat

import (
	"net"
	"testing"

	aether "github.com/ORBTR/aether"
)

// TestBindingBehaviourDifferentIPIsUnknown: a single binding whose reflexive IP
// differs from the local one proves only that some NAT exists; it cannot tell
// endpoint-independent from destination-dependent mapping, so both axes stay
// unknown rather than publishing a guess through ReflexiveAddress.NAT.
func TestBindingBehaviourDifferentIPIsUnknown(t *testing.T) {
	local := &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 5000}
	public := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 62000}
	if got := bindingBehaviour(local, public); got != (aether.NATBehaviour{}) {
		t.Fatalf("bindingBehaviour = %s; want both axes unknown", got)
	}
}

// TestBindingBehaviourSameIPIsEndpointIndependent: a reflexive IP equal to the
// local one means no NAT on the path, so mapping and filtering are both
// endpoint-independent.
func TestBindingBehaviourSameIPIsEndpointIndependent(t *testing.T) {
	ip := net.ParseIP("203.0.113.7")
	got := bindingBehaviour(&net.UDPAddr{IP: ip, Port: 5000}, &net.UDPAddr{IP: ip, Port: 5000})
	want := aether.NATBehaviour{Mapping: aether.MappingEndpointIndependent, Filtering: aether.FilteringEndpointIndependent}
	if got != want {
		t.Fatalf("bindingBehaviour = %s; want %s", got, want)
	}
}

// TestBindingBehaviourMissingAddressIsUnknown: with either address missing
// there is no mapping to classify.
func TestBindingBehaviourMissingAddressIsUnknown(t *testing.T) {
	local := &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 5000}
	if got := bindingBehaviour(nil, nil); got != (aether.NATBehaviour{}) {
		t.Fatalf("bindingBehaviour(nil, nil) = %s; want both axes unknown", got)
	}
	if got := bindingBehaviour(local, nil); got != (aether.NATBehaviour{}) {
		t.Fatalf("bindingBehaviour(local, nil) = %s; want both axes unknown", got)
	}
}
