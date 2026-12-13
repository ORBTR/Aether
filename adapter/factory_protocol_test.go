//go:build !js

/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package adapter

import "testing"

// NewSessionForProtocol labels every byte-stream session with the protocol it
// was built for, the TLS bootstrap's included, so the session's path, grade and
// frame class name the transport that carries it rather than another one that
// shares its adapter.
func TestByteStreamSessionReportsTheProtocolItWasBuiltFor(t *testing.T) {
	for _, proto := range byteStreamProtocols {
		t.Run(proto.String(), func(t *testing.T) {
			client, server := byteStreamPair(t, proto, nil, nil)
			if client.Protocol() != proto || server.Protocol() != proto {
				t.Errorf("sessions built for %v report %v and %v", proto, client.Protocol(), server.Protocol())
			}
		})
	}
}
