//go:build !js

/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package quic

import (
	"context"
	"fmt"
	"io"
	"net"

	"github.com/ORBTR/aether"
	"github.com/quic-go/quic-go"
)

// sessionConn is what a QuicSession uses of its QUIC connection: a *quic.Conn
// through nativeConn, or a stand-in a test hands newQuicSession. quic-go's Conn
// and streams are concrete types, so this interface is the seam Send and
// Receive are written against.
type sessionConn interface {
	OpenUniStreamSync(ctx context.Context) (io.WriteCloser, error)
	AcceptUniStream(ctx context.Context) (io.Reader, error)
	CloseWithError(code quic.ApplicationErrorCode, message string) error
	RemoteAddr() net.Addr
}

// nativeConn presents a *quic.Conn as a sessionConn. Each stream method returns
// a nil interface with its error, never an interface holding a nil pointer.
type nativeConn struct{ c *quic.Conn }

func (n nativeConn) OpenUniStreamSync(ctx context.Context) (io.WriteCloser, error) {
	st, err := n.c.OpenUniStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (n nativeConn) AcceptUniStream(ctx context.Context) (io.Reader, error) {
	st, err := n.c.AcceptUniStream(ctx)
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (n nativeConn) CloseWithError(code quic.ApplicationErrorCode, message string) error {
	return n.c.CloseWithError(code, message)
}

func (n nativeConn) RemoteAddr() net.Addr { return n.c.RemoteAddr() }

// QuicSession implements aether.Session for QUIC.
type QuicSession struct {
	localNode  aether.NodeID
	remoteNode aether.NodeID
	conn       sessionConn
}

// NewQuicSession creates a new QUIC session.
func NewQuicSession(localNode, remoteNode aether.NodeID, conn *quic.Conn) *QuicSession {
	return newQuicSession(localNode, remoteNode, nativeConn{c: conn})
}

// newQuicSession is NewQuicSession over any sessionConn.
func newQuicSession(localNode, remoteNode aether.NodeID, conn sessionConn) *QuicSession {
	return &QuicSession{
		localNode:  localNode,
		remoteNode: remoteNode,
		conn:       conn,
	}
}

// NetConn returns a net.Conn adapter for protocol-agnostic mux negotiation.
// Wraps the QUIC session in a ConnectionConn since QUIC doesn't have a raw net.Conn.
func (s *QuicSession) NetConn() net.Conn { return aether.NewConnectionConn(s) }

// Send transmits a payload by opening a new unidirectional stream.
func (s *QuicSession) Send(ctx context.Context, payload []byte) error {
	stream, err := s.conn.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}

	if _, err := stream.Write(payload); err != nil {
		// The write's error is the send's; the close only releases the stream.
		_ = stream.Close()
		return err
	}
	// Close sends the stream's FIN, which ends the payload for the peer's
	// Receive, so its error is the send's too.
	return stream.Close()
}

// Receive waits for a payload by accepting a unidirectional stream.
func (s *QuicSession) Receive(ctx context.Context) ([]byte, error) {
	stream, err := s.conn.AcceptUniStream(ctx)
	if err != nil {
		return nil, err
	}
	// Cap the read at MaxPayloadSize so a peer cannot stream
	// arbitrarily large data on a single uni-stream and OOM the process
	// (QUIC per-stream flow control only bounds in-flight bytes, not the
	// total io.ReadAll accumulates). Read one byte past the cap so an
	// over-limit stream is rejected rather than silently truncated. Mirrors
	// adapter/quic.go's length guard and adapter/noise_reliability.go's LimitReader.
	limited := io.LimitReader(stream, int64(aether.MaxPayloadSize)+1)
	payload, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(payload) > aether.MaxPayloadSize {
		return nil, fmt.Errorf("aether: quic payload too large (max %d bytes)", aether.MaxPayloadSize)
	}
	return payload, nil
}

// Close terminates the session.
func (s *QuicSession) Close() error {
	return s.conn.CloseWithError(0, "closed")
}

// RemoteAddr returns the remote address.
func (s *QuicSession) RemoteAddr() net.Addr {
	return s.conn.RemoteAddr()
}

// RemoteNodeID returns the ID of the connected peer.
func (s *QuicSession) RemoteNodeID() aether.NodeID {
	return s.remoteNode
}

func (s *QuicSession) Protocol() aether.Protocol { return aether.ProtoQUIC }
func (s *QuicSession) OnClose(fn func())         { /* QUIC handles lifecycle */ }
