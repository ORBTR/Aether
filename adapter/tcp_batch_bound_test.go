//go:build !js

/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package adapter

import (
	"bytes"
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ORBTR/aether"
)

// shortFormPeer is the far end of a TCPSession's conn, driven by hand, that answers
// the session's preface with the session's own offer, so the session chooses the
// short forms and its writeLoop coalesces queued frames into batches. wrap, when
// non-nil, stands between the session and its end of the pipe.
func shortFormPeer(t *testing.T, wrap func(net.Conn) net.Conn) *liteRawPeer {
	t.Helper()
	c, s := net.Pipe()
	conn := c
	if wrap != nil {
		conn = wrap(c)
	}
	sess := NewTCPSession(conn, "vl1_batch_local", "vl1_batch_raw", aether.ProtoTCP, aether.DefaultSessionOptions())
	t.Cleanup(func() { _ = sess.Close(); _ = s.Close() })
	_ = s.SetDeadline(time.Now().Add(60 * time.Second))
	offer, err := aether.ReadWireVersionsPreface(s)
	if err != nil {
		t.Fatalf("read preface: %v", err)
	}
	if err := aether.WriteWireVersionsPreface(s, offer); err != nil {
		t.Fatalf("write preface: %v", err)
	}
	chosen, err := aether.ChooseWireVersions(offer, offer)
	if err != nil {
		t.Fatalf("choose: %v", err)
	}
	if _, ok := chosen.Version(aether.WireVersionFrameShort); !ok {
		t.Fatalf("set %v chose no frame.short", chosen)
	}
	return &liteRawPeer{t: t, sess: sess, conn: s, decoder: wireDecoder(chosen)}
}

// framesOf returns what one ReadNextFrame read: a batch's frames, or the one frame.
func framesOf(f *aether.Frame, batch []*aether.Frame) []*aether.Frame {
	if batch != nil {
		return batch
	}
	return []*aether.Frame{f}
}

// TestTCPSession_ABatchCarriesAtMostTheClassFrameSize: the writeLoop coalesces queued
// frames into one batch only while their payloads together stay within the transport
// class's frame size, and writes a frame that would carry a batch past it on its own
// right after the batch, so no batch on the wire carries more. The peer's
// ReadNextFrame hands on none of a batch's frames before it has read them all, so a
// larger batch holds back the peer's delivery for its whole length. Small frames
// still travel as one batch, and every message arrives once, in order.
func TestTCPSession_ABatchCarriesAtMostTheClassFrameSize(t *testing.T) {
	p := shortFormPeer(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const id = 50
	st := p.open(ctx, id)
	limit := tcpBatchBytes(aether.ProtoTCP)
	// Two large messages together pass the limit; one large and the four small fit.
	sizes := []int{}
	for i := 0; i < 6; i++ {
		sizes = append(sizes, limit*5/8)
	}
	for i := 0; i < 4; i++ {
		sizes = append(sizes, 100)
	}
	send := func(i int) {
		t.Helper()
		msg := make([]byte, sizes[i])
		msg[0] = byte(i)
		if err := st.Send(ctx, msg); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	// The writeLoop takes the first message and waits on the pipe, which takes
	// nothing until this side reads, so the other nine wait in the scheduler.
	send(0)
	waitLong(t, "the writeLoop taking the first message", func() bool { return p.sess.sched.QueueLen(id) == 0 })
	for i := 1; i < len(sizes); i++ {
		send(i)
	}
	waitLong(t, "nine messages queued", func() bool { return p.sess.sched.QueueLen(id) == len(sizes)-1 })

	var got []int
	batches := 0
	for len(got) < len(sizes) {
		f, _, batch, err := aether.ReadNextFrame(p.conn, p.decoder)
		if err != nil {
			t.Fatalf("read after %d messages: %v", len(got), err)
		}
		if batch != nil {
			batches++
			payload := 0
			for _, b := range batch {
				payload += len(b.Payload)
			}
			if payload > limit {
				t.Fatalf("a batch of %d frames carries %d payload bytes, more than the class frame size %d", len(batch), payload, limit)
			}
		}
		for _, fr := range framesOf(f, batch) {
			if fr.StreamID != id || fr.Type != aether.TypeDATA {
				continue
			}
			i := int(fr.Payload[0])
			if i != len(got) || len(fr.Payload) != sizes[i] {
				t.Fatalf("message %d on the wire is message %d of %d bytes, want message %d of %d bytes",
					len(got), i, len(fr.Payload), len(got), sizes[len(got)])
			}
			got = append(got, i)
		}
	}
	if batches == 0 {
		t.Fatal("no batch on the wire: the last large message and the four small ones fit one")
	}
}

// slowConn hands the session's writes to its end of the pipe at most rate bytes a
// second, in 4 KiB pieces, as a socket with small buffers drains on a slow path.
type slowConn struct {
	net.Conn
	rate int
}

func (c slowConn) Write(b []byte) (int, error) {
	n := 0
	for n < len(b) {
		k := len(b) - n
		if k > 4096 {
			k = 4096
		}
		time.Sleep(time.Duration(k) * time.Second / time.Duration(c.rate))
		m, err := c.Conn.Write(b[n : n+k])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// TestTCPSession_APingWaitsAtMostOneFrameBehindBulkOnASlowConn: on a conn that drains
// slowly, a Ping begun while the writeLoop writes bulk messages waits for the write
// turn behind at most the frame being written, not behind every message the
// scheduler holds, so it answers within its context while the bulk still drains.
// Each message is twice the class frame size, so none joins a batch. At 512 KiB a
// second one message takes about 250 ms and the thirteen queued behind the first
// about 3 s.
func TestTCPSession_APingWaitsAtMostOneFrameBehindBulkOnASlowConn(t *testing.T) {
	const rate = 512 << 10
	p := shortFormPeer(t, func(c net.Conn) net.Conn { return slowConn{Conn: c, rate: rate} })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	streams := []*tcpStream{p.open(ctx, 60), p.open(ctx, 61)}
	size := 2 * tcpBatchBytes(aether.ProtoTCP)

	secondTurn := make(chan struct{})
	var taken atomic.Int32
	hook := func(*aether.Frame) {
		if taken.Add(1) == 2 {
			close(secondTurn)
		}
	}
	p.sess.afterDequeue.Store(&hook)
	if err := streams[0].Send(ctx, make([]byte, size)); err != nil {
		t.Fatalf("send: %v", err)
	}
	waitLong(t, "the writeLoop taking the first message", func() bool { return p.sess.sched.Len() == 0 })
	// Seven messages on each stream fit its send credit; thirteen wait in the scheduler.
	for i, st := range streams {
		for k := 0; k < 7-1+i; k++ {
			if err := st.Send(ctx, make([]byte, size)); err != nil {
				t.Fatalf("send on %d: %v", st.StreamID(), err)
			}
		}
	}

	// Read everything the session writes, and answer its PING with the PONG of the
	// same sequence number that the session's Ping waits for.
	go func() {
		for {
			f, _, batch, err := aether.ReadNextFrame(p.conn, p.decoder)
			if err != nil {
				return
			}
			for _, fr := range framesOf(f, batch) {
				if fr.Type == aether.TypePING {
					var buf bytes.Buffer
					pong := &aether.Frame{StreamID: fr.StreamID, Type: aether.TypePONG, SeqNo: fr.SeqNo}
					if _, err := aether.EncodeFrame(&buf, pong); err == nil {
						go func() { _, _ = p.conn.Write(buf.Bytes()) }()
					}
				}
			}
		}
	}()

	select {
	case <-secondTurn:
	case <-time.After(10 * time.Second):
		t.Fatal("the writeLoop never took a second turn")
	}
	pctx, pc := context.WithTimeout(ctx, 2*time.Second)
	defer pc()
	start := time.Now()
	if _, err := p.sess.Ping(pctx); err != nil {
		t.Fatalf("Ping begun during the bulk's second write turn: %v after %v; the turn held more than one message", err, time.Since(start))
	}
}

// A TCP session on a protocol with no transport class bounds its batches by
// ClassRAW's frame (1400), the smallest any path carries, never ClassSTREAM's
// 65536: a batch bound above the frame its path takes is what the class ceiling
// prevents. A session on TCP keeps ClassSTREAM's frame.
func TestTCPSession_AProtocolWithNoClassBatchesAtTheSmallestFrame(t *testing.T) {
	for _, tc := range []struct {
		proto aether.Protocol
		want  int
	}{
		{aether.ProtoUnknown, 1400},
		{aether.ProtoTCP, 65536},
	} {
		local, remote := net.Pipe()
		s := NewTCPSession(local, "batch_local", "batch_remote", tc.proto, aether.DefaultSessionOptions())
		if s.batchBytes != tc.want {
			t.Errorf("NewTCPSession(%v).batchBytes = %d, want %d", tc.proto, s.batchBytes, tc.want)
		}
		_ = s.Close()
		_ = remote.Close()
	}
}
