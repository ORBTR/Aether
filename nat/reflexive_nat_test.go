/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package nat

import (
	"context"
	"net"
	"testing"

	aether "github.com/ORBTR/aether"
	"github.com/pion/stun/v3"
)

// TestDiscoverReflexiveAddrCarriesWhatTheBindingShows: the reflexive address a
// binding returns carries the RFC 5780 pair that one binding can show, both axes
// endpoint-independent when the reflexive IP is the local one and unknown
// otherwise.
func TestDiscoverReflexiveAddrCarriesWhatTheBindingShows(t *testing.T) {
	cases := []struct {
		mapped net.IP
		want   aether.NATBehaviour
	}{
		{net.IPv4(127, 0, 0, 1), aether.NATBehaviour{Mapping: aether.MappingEndpointIndependent, Filtering: aether.FilteringEndpointIndependent}},
		{net.ParseIP("198.51.100.7"), aether.NATBehaviour{}},
	}
	for _, c := range cases {
		mapped := c.mapped
		srv := ael08RogueResponder(t, func(req *stun.Message) *stun.Message {
			return stun.MustBuild(stun.NewTransactionIDSetter(req.TransactionID), stun.BindingSuccess,
				&stun.XORMappedAddress{IP: mapped, Port: 4444})
		})
		r, err := ael08NewClient(t, srv).DiscoverReflexiveAddr(context.Background(), ael08LocalAddr())
		if err != nil {
			t.Fatalf("mapped %s: DiscoverReflexiveAddr: %v", mapped, err)
		}
		if r.NAT != c.want {
			t.Errorf("mapped %s: ReflexiveAddress.NAT = %s, want %s", mapped, r.NAT, c.want)
		}
	}
}
