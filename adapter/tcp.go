//go:build !js

/*
 * Copyright (c) 2026 ORBTR Pty Ltd. All Rights Reserved.
 * Queries: licensing@orbtr.com.au
 */
package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ORBTR/aether"
	"github.com/ORBTR/aether/abuse"
	"github.com/ORBTR/aether/flow"
	"github.com/ORBTR/aether/health"
	"github.com/ORBTR/aether/reliability"
	"github.com/ORBTR/aether/scheduler"
	"golang.org/x/sync/semaphore"
)

// DefaultTCPMaxConcurrentStreams is the stream cap for TCP/WS/gRPC
// sessions (lower than Noise-UDP because one TCP conn is a narrower
// pipe and the head-of-line blocking risk from too many streams is higher).
// registerStream refuses opens past it with RESET(ResetRefused).
const DefaultTCPMaxConcurrentStreams = 256

// The per-StreamID backlog tuning constants (aether.MaxByIDBacklogPerStream,
// aether.ByIDBacklogGrace) live in the root package beside StreamAcceptor
// (stream_acceptor.go), which the Noise, TCP and QUIC adapters share, so one
// limit governs every adapter's accept backlog and none redeclares it here.

// TCPSession implements Session over a byte-stream connection (TCP, TLS,
// WebSocket, gRPC, a QUIC stream): the Lite profile. It provides Aether
// multiplexing (all streams share one conn), the stream lifecycle and the
// priority scheduler. Reliability, flow control and congestion control belong
// to the transport, so a session keeps no stream or connection credit, writes
// no WINDOW_UPDATE or CONGESTION frame and acts on none it reads
// (dispatchFrame). What bounds a peer's unread messages is the stream's delivery
// queue, whose overflow ends that stream with a typed reset (enqueueDelivery).
type TCPSession struct {
	// BaseSession owns the identity + lifecycle + accessor surface
	// (LocalNodeID/RemoteNodeID/LocalPeerID/RemotePeerID/ConnectionID/
	// Capabilities/Protocol/Health/IsClosed/LastActivity/IdleTimeout)
	// shared with the Noise + QUIC adapters. Embedded as a pointer so
	// the close-signal channel + sync.Once are safe across the read /
	// write / housekeeping goroutines.
	*aether.BaseSession

	mu   sync.Mutex
	conn net.Conn

	layout  aether.StreamLayout
	opts    aether.SessionOptions
	streams map[uint64]*tcpStream

	// acceptor owns per-StreamID accept dispatch — pinned waiters,
	// per-ID backlog, and the FIFO that AcceptStream drains. Shared
	// transport-agnostic implementation in the root aether package, so
	// the Noise, TCP, and QUIC adapters do not each carry their own
	// channel + push-mode shim. handleOpen calls acceptor.Notify;
	// AcceptStream and AcceptStreamByID delegate to it.
	acceptor *aether.StreamAcceptor

	// writeTurn is the one turn to write to the conn, a one-slot channel a writer
	// fills (takeWriteTurn) before its first byte and empties (releaseWriteTurn) once
	// its frame is written, so frames never interleave on the byte stream. It is a
	// channel rather than a mutex because a writer with a context waits for it under
	// that context: a Ping, an OpenStream's SYN and a GoAway return at their
	// context's end while the writeLoop's write waits on a conn that takes nothing.
	// newTCPSession holds it until the preface is written (writePreface).
	writeTurn chan struct{}
	sched     *scheduler.Scheduler
	// out is the session's one path to the conn for frames and the preface: every
	// writer holds writeTurn and writes through it (sessionWriter).
	out *sessionWriter
	// control carries to the writeLoop every frame the readLoop answers the peer with:
	// a RESET's acknowledgment, a refusal, a PONG, an overrun's RESET, an abuse GOAWAY
	// (queueControl). The writeLoop writes them ahead of the scheduler's frames
	// (writeControl), and the readLoop never writes to the conn: a readLoop waiting on
	// a write stops reading, and two peers whose readLoops each wait on a write the
	// other is not reading stop both sessions, on net.Pipe at once and on a socket once
	// both buffers fill. Its room is the session's stream cap, the most RESETs a peer
	// holds waiting for this side's acknowledgment (holdForResetLocked on the peer);
	// the readLoop waits for room on a full queue, which a peer reaches only by sending
	// more frames to answer than that while it reads nothing.
	control chan controlWrite
	// batchBytes bounds the payload bytes writeScheduled coalesces into one batch: the
	// transport class's frame size (tcpBatchBytes of the session's protocol).
	// The writeLoop holds the write turn for a whole batch, and the peer's
	// ReadNextFrame hands on none of a batch's frames before it has read them all, so
	// on a conn that drains slowly an unbounded batch holds this side's Ping and
	// control frames, and the peer's delivery and its sight of any inbound activity,
	// for the batch's whole length.
	batchBytes int
	// afterDequeue is a test seam, nil outside tests: the writeLoop calls it with each
	// frame it has taken from the scheduler, holding the write turn, before it writes
	// the frame, so a test can race a direct write against a frame already taken.
	afterDequeue atomic.Pointer[func(*aether.Frame)]
	// queuedFrames maps a DATA frame between Send and the conn to the room it took
	// on its stream's sendRoom, which frameWritten gives back once it is written and
	// releaseStream when the scheduler drops it. The map finds the stream the frame
	// was charged to, since a later stream may hold the ID by then.
	queuedFrames sync.Map // *aether.Frame -> queuedFrame
	// txCompressor and rxCompressor are separate compressor states for TX
	// (encode: writeFrame, writeLoop's EncodeBatch) and RX (decode: readLoop's
	// ReadNextFrame), so cross-direction traffic never pollutes
	// SessionCompState identity (lastSender/lastReceiver) or a stream's
	// lastSeqNo/frameCount: one shared instance would flip the reconstructed
	// identity with the direction of the most recent full header and
	// cross-increment the frameCount%64 resync cadence, where dedicated state
	// per direction tracks identically on both peers. Both write and read
	// full frames only until readPreface applies the chosen set, so a frame
	// written before the peer's preface is read is a full frame.
	txCompressor *aether.Compressor
	rxCompressor *aether.Compressor

	// streamRefused counts peer-initiated OPEN requests rejected because
	// MaxConcurrentStreams was reached (registerStream).
	streamRefused uint64

	// streamGenerations numbers the streams this session opens; OpenStream states
	// each one's number in its SYN, and its CLOSE and RESET name it by that number
	// (tcpStream.incarnation).
	streamGenerations atomic.Uint64

	// pendingResets holds, per stream ID, the stream a RESET this side wrote names
	// (sendReset, sendRefused) until the peer's acknowledgment of it comes
	// (resetAcknowledged). registerStream refuses a local OpenStream of such an ID.
	// Guarded by s.mu; at most streamCap entries (holdForResetLocked).
	pendingResets map[uint64]aether.StreamIncarnation

	// recvMemory is what this session's delivery queues hold, against the bounds
	// profile's session and per-peer ceilings (tcpStream.enqueueDelivery), and the
	// queues of ended streams, which housekeepingTick's sweep and makeQueueRoom
	// discard. A session built under a remote node ID its transport proved
	// (NewTCPSession) shares that peer's entry in peerMemoryLedgers; one built
	// under an ID the remote only stated (NewSessionForStatedPeer) holds a
	// per-peer ceiling of its own, so its queues never take another node's room.
	recvMemory

	// Protocol-agnostic capabilities (cross-adapter parity with Noise —
	// these aren't Noise-specific concerns, they're session-level).
	streamGC     *aether.StreamGC     // idle stream auto-RESET
	abuseTracker *aether.AbuseTracker // per-peer misbehaviour scoring + threshold-breaker
	tickStop     chan struct{}        // shuts down the housekeeping ticker

	// Per-session delivery counters, session-aggregate across streams, the
	// same type NoiseSession.deliveryStats is. enqueueDelivery counts each
	// message it queues as delivered, and overrun counts the message that
	// does not fit the queue, the one the stream's reset refuses, both as
	// backpressure and as dropped with its bytes. Surfaced through
	// DeliveryStats() for the consumer that sums a session's stats.
	deliveryStats DeliveryStats

	// wireOffer is the wire version offer this session's preface sends:
	// aether's entries plus opts.WireVersions (aether.LocalWireVersions).
	// wireOfferErr is that merge's refusal, which closes the session before
	// any preface is written. Both are set in newTCPSession before any
	// goroutine starts and never change.
	wireOffer    aether.WireVersions
	wireOfferErr error

	// wireExchange is the preface exchange: OpenStream waits on it, and readLoop
	// decodes no frame before it. prefaceWritten closes once this side's preface
	// write has returned, so a refusing readLoop can let its preface reach the peer
	// before the conn closes and the peer reaches the same refusal.
	wireExchange
	prefaceWritten chan struct{}
	prefaceTimeout time.Duration

	// fragRecv is what a fragment this session receives must match. A
	// TCPSession's identity is established by its caller before construction
	// and binds it to no network key, so it has no realm: fragRecv refuses
	// every fragment (FragmentNoRealm), and Send never splits a message.
	// readPreface sets it from the chosen set before readLoop decodes a
	// frame; only readLoop reads it.
	fragRecv *FragmentReceiver
}

// controlWrite is one entry of the control queue: a frame for the writeLoop to write
// and what runs once it is written, outside the write turn. A nil frame writes
// nothing and runs only after, which is how the abuse close follows its GOAWAY.
type controlWrite struct {
	frame *aether.Frame
	after func()
}

// queuedFrame is what a frame on its way to the conn holds on its stream's sendRoom.
type queuedFrame struct {
	st   *tcpStream
	cost int64
}

// tcpStream is a single Aether stream multiplexed over a TCP connection.
type tcpStream struct {
	streamID uint64
	config   aether.StreamConfig
	session  *TCPSession
	state    *aether.StreamStateMachine
	// recvQ is the stream's delivery queue: the readLoop (deliverToStream,
	// through enqueueDelivery) puts each whole in-order message on it without
	// waiting, and Receive takes them. Its bound is the bounds profile's stream
	// credit, in the bytes recvQueue counts (messageCredit), and not a count of
	// messages, beside the session's and the peer's ceilings over every queue
	// (recvMemory). A message that does not fit ends the stream through overrun,
	// because the readLoop also answers PING and serves the control plane and
	// every other stream, so it cannot wait on this consumer, and the peer's
	// sender holds no aether credit that would stop it first. A queue is never
	// closed: its end is recvDone, which closeRecvOnce closes exactly once
	// (recvOnce) and Receive selects on, taking what recvQ still holds before
	// it returns the stream's end. handleOpen and OpenStream build both.
	recvQ    *recvQueue
	recvDone chan struct{}
	// endErr is the reason the stream ended, when it is not an ordinary end:
	// aether.ErrStreamOverrun after either side's delivery queue overran
	// (overrun here, the peer's RESET(ResetFlowCtrl) in handleReset), or
	// aether.ErrStreamRefused after the peer's RESET(ResetRefused), or
	// aether.ErrStreamTimedOut after the peer's RESET(ResetTimeout). Receive
	// returns it, once recvQ is drained, where it would return io.EOF, and
	// Send returns it for a stream that can no longer send. setEnd keeps the
	// first reason; nil means io.EOF.
	endErr atomic.Pointer[error]
	// fragBuf takes a peer's fragments (DATA frames flagged
	// aether.FlagFRAGMENT) and refuses each against the session's fragRecv,
	// which has no realm. Touched only by the readLoop (deliverToStream).
	fragBuf  *FragmentBuffer
	observe  *reliability.ObserveEngine // ACK-observe metrics (no enforcement)
	localSeq uint32                     // monotonic counter (TCP doesn't set SeqNo)
	// sendRoom bounds the bytes this stream has between Send and the conn, in
	// messageCredit, at the bounds profile's stream credit. The transport's
	// backpressure reaches Send through it: a conn that stops taking bytes stops the
	// writeLoop, the scheduler fills, and the next Send waits (awaitSendRoom).
	// sendEnded closes (endSend) once the stream can send no more, releasing Sends
	// waiting for room that will not come.
	sendRoom    *semaphore.Weighted
	sendEnded   chan struct{}
	sendEndOnce sync.Once
	// mu makes Send's state check and its Enqueue one step against Close's
	// transition and Enqueue, so no DATA is queued behind the stream's CLOSE:
	// the peer's receive side ends at that CLOSE (handleClose) and would refuse
	// DATA behind it after Send had returned nil.
	mu       sync.Mutex
	connOnce sync.Once
	connView net.Conn // cached net.Conn wrapper
	recvOnce sync.Once
	// closeFrame is the CLOSE that Close queued, and closeWritten says the
	// writeLoop has written it (frameWritten); s.mu guards both. The stream stays
	// in the session until closeWritten and the peer's CLOSE have both come
	// (leaveIfEndedLocked), because the scheduler drops what a stream still has
	// queued when it unregisters, which would lose this side's DATA and its CLOSE
	// to a peer's CLOSE that arrives first.
	closeFrame   *aether.Frame
	closeWritten bool

	// incarnation names this stream among those that have used its ID on the
	// session, as this side states it: the opener's generation, from this session's
	// streamGenerations when this side opened it (OpenStream) and from the peer's
	// SYN when the peer did (handleOpen), with WriterOpened set when this side
	// opened it. Its CLOSE and RESET state it, and handleClose and handleReset end
	// the stream only for a frame that names it (namedBy): the peer writes its CLOSE
	// or RESET of a stream before it reads this side's RESET of it, so on the
	// ordered byte stream such a frame can follow this side's reopening of the ID,
	// and would otherwise end the new stream. Set before the stream is registered,
	// read-only after.
	incarnation aether.StreamIncarnation
}

// namedBy reports whether inc, read from a frame of the peer's, names this stream:
// the same generation, and the peer's WriterOpened the opposite of this side's.
func (st *tcpStream) namedBy(inc aether.StreamIncarnation) bool {
	return inc.Generation == st.incarnation.Generation && inc.WriterOpened != st.incarnation.WriterOpened
}

// closeRecvOnce ends the stream's receive side exactly once: it ends recvQ, so
// enqueueDelivery queues nothing more, and closes recvDone, on which Receive
// returns what recvQ still holds and then the stream's end (endError). Every
// termination path calls it (handleClose, handleReset, overrun, Reset, the
// OpenStream rollback, the stream GC through Reset), from the readLoop and from
// application goroutines, so recvOnce keeps the close idempotent.
func (st *tcpStream) closeRecvOnce() {
	st.recvOnce.Do(func() {
		st.recvQ.end()
		close(st.recvDone)
	})
}

// setEnd records why the stream ended when that is not an ordinary end
// (endErr). The first reason is kept, so a RESET the peer sends after this
// side's overrun does not replace this side's own reason.
func (st *tcpStream) setEnd(err error) {
	st.endErr.CompareAndSwap(nil, &err)
}

// endError is what Receive returns once the receive side has ended and recvQ
// is drained, and what Send returns for a stream that can no longer send: the
// recorded reason (endErr) with the stream's ID, or ordinary when none was
// recorded.
func (st *tcpStream) endError(ordinary error) error {
	if p := st.endErr.Load(); p != nil {
		return fmt.Errorf("stream %d: %w", st.streamID, *p)
	}
	return ordinary
}

// endSend releases every Send waiting on sendRoom for a stream that can send no
// more. Idempotent; handleReset, sendReset and leaveIfEndedLocked call it.
func (st *tcpStream) endSend() {
	st.sendEndOnce.Do(func() { close(st.sendEnded) })
}

// awaitSendRoom takes n bytes of the stream's room between Send and the conn,
// waiting while the scheduler holds as much as the bounds profile's stream credit
// allows. The wait runs under the caller's context, so a cancelled caller or a
// passed StreamConn deadline stops it, and for at most flow.ConsumeTimeout, Noise's
// wait for credit. Both of those end in flow.ErrCreditExhausted, the backpressure a
// caller reads on every profile; nothing has been queued. A session that closes or a
// stream that ends meanwhile returns what Send returns for that end, once the wait
// has seen it.
func (st *tcpStream) awaitSendRoom(ctx context.Context, n int64) error {
	if st.sendRoom.TryAcquire(n) {
		return nil
	}
	s := st.session
	wait, cancel := context.WithTimeout(ctx, flow.ConsumeTimeout)
	defer cancel()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-st.sendEnded:
			cancel()
		case <-s.CloseSignal():
			cancel()
		case <-stop:
		}
	}()
	err := st.sendRoom.Acquire(wait, n)
	switch {
	case err == nil:
		return nil
	case s.IsClosed():
		return s.closedError()
	case !st.state.CanSend():
		return st.endError(fmt.Errorf("stream %d: cannot send (state=%s)", st.streamID, st.state.State()))
	case ctx.Err() != nil:
		return fmt.Errorf("stream %d: %w: %w", st.streamID, flow.ErrCreditExhausted, ctx.Err())
	}
	return fmt.Errorf("stream %d: %w: the conn took nothing of %d queued bytes for %s",
		st.streamID, flow.ErrCreditExhausted, flow.CurrentBounds().StreamCredit, flow.ConsumeTimeout)
}

// enqueueDelivery puts one whole in-order message on the stream's delivery
// queue (recvQ) without waiting: the readLoop (deliverToStream) calls it, and
// the readLoop also answers PING and serves the control plane and every other
// stream, so it never waits on one stream's consumer. It returns true when the
// message is queued for Receive. It returns false in two cases. The receive
// side has already ended (the peer's CLOSE or RESET, this side's Reset or
// overrun), so the message is one the peer sent after its own end or after this
// side's RESET, which tells the peer the stream is gone. Or the message would
// take the queue past the bounds profile's stream credit, the session's queues past
// its session ceiling or the peer's past its per-peer ceiling, all in messageCredit
// (makeQueueRoom first discards a queue a RESET ended to make that room): the stream
// ends through overrun, which refuses this message and every later one with a RESET
// the sender reads as aether.ErrStreamOverrun, while the consumer still reads every
// message queued ahead of it. A stream that goes on loses no message: the sender holds
// no aether credit that would stop it short of the queue, so the refusal is how the
// queue's bound reaches the sender.
func (st *tcpStream) enqueueDelivery(payload []byte) bool {
	s := st.session
	bounds := flow.CurrentBounds()
	s.makeQueueRoom(recvItemCost(payload), bounds.SessionMemoryCeiling)
	switch st.recvQ.push(payload, bounds.StreamCredit, bounds.SessionMemoryCeiling) {
	case pushQueued:
		st.session.deliveryStats.recordDelivered(st.streamID)
		return true
	case pushEnded:
		return false
	}
	st.overrun(len(payload))
	return false
}

// overrun ends a stream whose delivery queue cannot take the next message the
// readLoop has for it (enqueueDelivery). It counts that message as having met
// a full queue and as dropped (DeliveryStats, which the consumer summing a
// session's stats reads), records aether.ErrStreamOverrun as the stream's end,
// ends the receive side, so Receive returns every message recvQ holds and then
// aether.ErrStreamOverrun, then writes the peer RESET(ResetFlowCtrl), which the
// peer's handleReset reads as aether.ErrStreamOverrun, and takes the stream out
// of the session (queueReset). The receive side ends first so the consumer's end
// does not wait on that RESET. It runs on the readLoop, so the RESET goes to the
// writeLoop through the control queue, as its PONG and its refusal RESET do.
// No abuse is charged: an honest sender reaches it by sending faster than the
// consumer reads.
func (st *tcpStream) overrun(n int) {
	s := st.session
	s.deliveryStats.recordBackpressure(st.streamID)
	s.deliveryStats.recordDropped(st.streamID, n)
	st.setEnd(aether.ErrStreamOverrun)
	dbgTCP.Printf("enqueueDelivery: stream %d delivery queue full (%d bytes unread, next %d), resetting with ResetFlowCtrl",
		st.streamID, st.recvQ.queuedBytes(), n)
	st.closeRecvOnce()
	st.queueReset(aether.ResetFlowCtrl)
}

// sendReset moves the stream to reset, takes it out of the session (s.streams, the
// scheduler, which drops what the stream still has queued, and the stream GC:
// releaseStream), holds its ID against a local OpenStream until the peer
// acknowledges the RESET (holdForResetLocked), writes RESET(reason) to the peer and
// clears both directional compressors' per-stream state, an unbounded map
// (codec_short.go Compressor.streams). Reset, the funnel for every local teardown (a
// direct Reset, the stream GC's idle reap, the acceptor's close), and overrun call
// it; it returns the RESET write's error. A stream that has already left the session
// writes nothing and touches nothing: the peer has finished with it, and a later
// stream may hold the ID, on both ends, which a RESET under that ID would end, and
// whose scheduler slot and map entry a release would take away.
//
// The stream leaves before the RESET is written, so no DATA or CLOSE of it reaches the
// conn after the RESET: Send and Close queue only for the stream s.streams holds
// (queueFrame), the scheduler has dropped what was queued, and a frame the writeLoop
// has already taken goes out ahead of the RESET (writeLoop). The hold is recorded in
// the same step, before the write, since the peer's acknowledgment can be read before
// the write returns.
func (st *tcpStream) sendReset(reason aether.ResetReason) error {
	s := st.session
	frame := st.leaveForReset(reason)
	if frame == nil {
		return nil
	}
	err := s.writeFrame(frame)
	st.recvQ.peerEnded()
	s.trackEnded(st.recvQ)
	s.txCompressor.RemoveStream(st.streamID)
	s.rxCompressor.RemoveStream(st.streamID)
	return err
}

// queueReset is sendReset for a caller that must not wait on the conn: the readLoop
// (overrun, and refuseUnaccepted through handleOpen) and the acceptor's backlog timer.
// It hands the RESET to the writeLoop (queueControl), which writes it behind every
// frame of the stream it had already taken, as sendReset's write is, and drops the
// transmit compressor's state for the ID once it is written, since writing it as a
// full frame records that state again (forgetTransmitState). The receive side's
// state goes at once, as the peer's later frames for the stream decode the same
// without it.
func (st *tcpStream) queueReset(reason aether.ResetReason) {
	s := st.session
	frame := st.leaveForReset(reason)
	if frame == nil {
		return
	}
	st.recvQ.peerEnded()
	s.trackEnded(st.recvQ)
	s.rxCompressor.RemoveStream(st.streamID)
	id := st.streamID
	_ = s.queueControl(frame, func() { s.forgetTransmitState(id) })
}

// leaveForReset is the first half of sendReset and queueReset: under s.mu it moves the
// stream to reset, takes it out of s.streams and the scheduler (releaseStream) and
// records the hold on its ID, and it returns the RESET to write, or nil for a stream
// that has already left the session.
func (st *tcpStream) leaveForReset(reason aether.ResetReason) *aether.Frame {
	s := st.session
	s.mu.Lock()
	if cur, ok := s.streams[st.streamID]; !ok || cur != st {
		s.mu.Unlock()
		return nil
	}
	recordStreamEvent(st.state, aether.EventSendReset)
	st.endSend()
	delete(s.streams, st.streamID)
	s.releaseStream(st.streamID)
	s.holdForResetLocked(st.streamID, st.incarnation)
	s.mu.Unlock()
	payload := aether.EncodeResetPayload(aether.ResetPayload{Reason: reason, Incarnation: st.incarnation})
	return &aether.Frame{
		SenderID:   s.LocalPeerID(),
		ReceiverID: s.RemotePeerID(),
		StreamID:   st.streamID,
		Type:       aether.TypeRESET,
		Length:     uint32(len(payload)),
		Payload:    payload,
	}
}

// NewTCPSession creates an Aether session over a TCP-family connection.
// `proto` must identify the underlying transport (ProtoTCP,
// ProtoWebSocket, ProtoGRPC) — WebSocket and gRPC share TCP's framing
// logic but need their own Protocol() identifier for capability
// reporting.
//
// Always takes SessionOptions. Numeric zero-values (MaxConcurrentStreams,
// MaxFECGroups, SessionIdleTimeout, CongestionAlgo) fall back to
// documented defaults via aether.NormalizeSessionOptions. Boolean fields
// are honoured as-supplied — start from aether.DefaultSessionOptions()
// if you want compression / header compression / scheduler etc. enabled
// and only want to override specific fields.
//
// Protocol-agnostic capability parity with NoiseSession — the
// following honour opts end-to-end on TCP/WS/gRPC, matching the Noise
// adapter's behaviour:
//
//   - `FrameLogging` / `HeaderComp` — per-frame gated
//   - `Compression` — not read: this session writes no frame flagged
//     FlagCOMPRESSED (encodeFrameLocked deflates nothing), and inflates one
//     its peer writes (dispatchFrame) whatever the option says
//   - `MaxConcurrentStreams` — RESET(Refused) + `reportAbuse` on excess
//   - `SessionIdleTimeout` — background tick closes idle sessions
//   - `AbuseScoreCapable` — per-peer misbehaviour scoring + circuit
//     breaker via `SetAbuseScoreRegistry`
//   - `StreamGC` — idle stream auto-RESET after timeout
//
// The ticker goroutine (`housekeepingTick`) handles idle eviction +
// stream GC — a single ticker covers both so we don't accumulate one
// goroutine per concern.
//
// remoteNodeID keys the per-peer memory ledger (peerMemoryLedgers), so it must
// be the identity conn's transport proved; a session whose remote ID is a label
// the remote stated is built through NewSessionForStatedPeer, which gives it a
// ledger of its own.
func NewTCPSession(conn net.Conn, localNodeID, remoteNodeID aether.NodeID, proto aether.Protocol, opts aether.SessionOptions) *TCPSession {
	return newTCPSession(conn, localNodeID, remoteNodeID, proto, opts, true)
}

// tcpBatchBytes is the batch bound of a TCP session on proto: the frame size of
// proto's transport class. A protocol with no class gets ClassRAW's frame, the
// smallest any path carries, because a bound above the frame the path takes is
// the overflow the class ceiling exists to prevent, while a smaller one only
// coalesces less. DefaultsForClass cannot refuse the class it is then given,
// which is ClassRAW or one TransportClassForProtocol named.
func tcpBatchBytes(proto aether.Protocol) int {
	class, err := aether.TransportClassForProtocol(proto)
	if err != nil {
		class = aether.ClassRAW
	}
	defaults, _ := aether.DefaultsForClass(class)
	return defaults.MaxFrameSize
}

// newTCPSession is NewTCPSession with the choice of per-peer memory ledger:
// sharedPeer joins the remote node ID's entry in peerMemoryLedgers, which every
// session to that node built under a proved ID shares, Noise sessions included;
// false gives the session a ledger of its own at the same ceiling
// (recvMemory.joinPeerMemory), for NewSessionForStatedPeer, whose caller holds
// only the ID the remote stated, so sharing it would let one peer fill another's
// room and send that node's streams a typed reset.
func newTCPSession(conn net.Conn, localNodeID, remoteNodeID aether.NodeID, proto aether.Protocol, opts aether.SessionOptions, sharedPeer bool) *TCPSession {
	opts = aether.NormalizeSessionOptions(opts)
	base := aether.NewBaseSession(localNodeID, remoteNodeID, proto)
	base.SetHealthMonitor(health.NewMonitor(0.2))
	base.SetIdleTimeouts(opts.SessionIdleTimeout, aether.DefaultSessionIdleTimeout)
	s := &TCPSession{
		BaseSession:  base,
		conn:         conn,
		layout:       aether.DefaultStreamLayout(),
		opts:         opts,
		streams:      make(map[uint64]*tcpStream),
		sched:        scheduler.NewScheduler(),
		writeTurn:    make(chan struct{}, 1),
		batchBytes:   tcpBatchBytes(proto),
		txCompressor: aether.NewCompressor(), // encode-side state
		rxCompressor: aether.NewCompressor(), // decode-side state
		tickStop:     make(chan struct{}),

		wireExchange:   newWireExchange(),
		prefaceWritten: make(chan struct{}),
		prefaceTimeout: wireVersionsPrefaceTimeout,
	}
	// A write that starts once the session has closed (CloseWithError's RESETs of
	// unaccepted streams) waits for the conn at most one keepalive probe's wait on
	// this path, so a close on a conn that takes nothing still reaches its conn.Close.
	s.out = newSessionWriter(conn, base.CloseSignal(), func() time.Duration {
		return aether.KeepalivePlanFor(s).ProbeTimeout
	})
	s.control = make(chan controlWrite, s.streamCap())
	// The live stream IDs are this side's streams and the peer's, each within the
	// stream cap, so the receive compressor records no more than twice it.
	s.rxCompressor.BoundStreams(2 * s.streamCap())
	s.joinPeerMemory(remoteNodeID, sharedPeer)
	s.wireOffer, s.wireOfferErr = aether.LocalWireVersions(opts.WireVersions)
	// Per-peer abuse tracker — per-session registry by default,
	// overridable via SetAbuseScoreRegistry for cross-session scoring.
	// The tracker wraps the registry plus the threshold-breaker
	// GoAway + close hooks so reportAbuse stays a one-liner. The readLoop
	// reports most abuse, so the GOAWAY goes through the control queue and the
	// close follows it there (closeBehindControl).
	s.abuseTracker = aether.NewAbuseTracker(
		abuse.New[aether.NodeID](abuse.DefaultConfig()),
		remoteNodeID,
		func(reason aether.GoAwayReason, msg string) error {
			return aether.SendGoAway(s.queueControlFrame, s.LocalPeerID(), s.RemotePeerID(), s.layout.Control, reason, msg)
		},
		s.closeBehindControl,
		dbgTCP.Printf,
	)
	// Per-StreamID accept dispatch + AcceptStream FIFO — shared
	// implementation in the root aether package. NonBlockingDrop: when the
	// FIFO is full the acceptor refuses the stream (refuseUnaccepted) rather
	// than hold the readLoop, which runs handleOpen. Claimed: the IDs the
	// session's consumers take only by AcceptStreamByID.
	s.acceptor = aether.NewStreamAcceptor(aether.StreamAcceptorConfig{
		Mode:      aether.NonBlockingDrop,
		Closed:    base.CloseSignal(),
		ErrClosed: aether.ErrSessionClosed,
		Refuse:    s.refuseUnaccepted,
		Claimed:   opts.ClaimedStreams,
	})
	// Stream GC — the Noise adapter builds the same one: IDs below
	// aether.StreamGCExemptBelow and opts.SessionLifetimeStreams are never reset
	// for idleness; any other stream idle for opts.StreamIdleTimeout is.
	s.streamGC = aether.NewSessionStreamGC(opts, func(streamID uint64) {
		dbgTCP.Printf("StreamGC: resetting idle stream %d", streamID)
		s.mu.Lock()
		st, ok := s.streams[streamID]
		s.mu.Unlock()
		if !ok {
			return
		}
		// st.Reset deletes from s.streams, ends the receive side, releaseStream.
		_ = st.Reset(aether.ResetTimeout)
	})
	go s.streamGC.Start()

	// Clear any deadline the transport left armed on the conn during its
	// dial/handshake phase. Two known leak sources, both landing here:
	//   - WebSocket dial: gobwas/ws applies the dial context's deadline
	//     to the socket for the handshake and never clears it (the hijack
	//     dial in websocket/transport.go clears its own), so the socket
	//     carries the dialler's context deadline into the session.
	//   - WebSocket/TLS accept: a hijacked HTTP connection keeps whatever
	//     Read/Idle timeout the serving http.Server armed on it.
	// A TCPSession is long-lived and owns its liveness via the keepalive
	// stream + housekeepingTick idle eviction — readLoop blocks
	// indefinitely by design. A leftover deadline fires mid-session and
	// kills it at the dialler's context deadline (gobwas/ws leaves it armed
	// on the socket). Cleared once here, at the
	// single chokepoint every stream transport (WebSocket, TLS) funnels
	// through, so no transport can leak a deadline into a live session.
	_ = conn.SetDeadline(time.Time{})

	// The preface is the first thing written. Every frame write holds the
	// write turn, so taking it here and releasing it in writePreface, once the
	// preface write returns, orders the preface ahead of any frame whichever
	// goroutine writes first.
	s.writeTurn <- struct{}{}
	s.wireTimer.Store(time.AfterFunc(s.prefaceTimeout, func() {
		if s.finishWireVersions(aether.NegotiatedWireVersions{}, errWireVersionsPrefaceTimeout) {
			s.endWith(errWireVersionsPrefaceTimeout)
		}
	}))
	go s.writePreface()
	go s.readLoop()
	go s.writeLoop()
	go s.housekeepingTick()
	return s
}

// writePreface writes this session's wire version preface, then releases
// the write turn newTCPSession took. A malformed local offer writes nothing.
// A failed write ends the exchange, if it is still open, and closes the
// session. The turn is released before any close so the close path's own
// frame writes cannot wait on it.
func (s *TCPSession) writePreface() {
	err := s.wireOfferErr
	if err == nil {
		err = aether.WriteWireVersionsPreface(s.out, s.wireOffer)
		if err != nil {
			err = fmt.Errorf("wire versions preface write: %w", err)
		}
	}
	s.releaseWriteTurn()
	close(s.prefaceWritten)
	if err != nil {
		s.finishWireVersions(aether.NegotiatedWireVersions{}, err)
		s.endWith(err)
	}
}

// readPreface reads the peer's preface (bounded by
// aether.ReadWireVersionsPreface and wireVersionsPrefaceTimeout) and makes
// the choice from the two offers. It runs at the head of readLoop, so on a
// refusal no frame has been decoded and no stream exists.
func (s *TCPSession) readPreface() error {
	if s.wireOfferErr != nil {
		return s.wireOfferErr
	}
	peer, err := aether.ReadWireVersionsPreface(s.conn)
	if err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return fmt.Errorf("wire versions preface: %w", err)
	}
	chosen, err := aether.ChooseWireVersions(s.wireOffer, peer)
	if err != nil {
		return err
	}
	// The grammar is set before readLoop decodes the peer's first frame,
	// which follows its preface on the conn, and before this side's writers
	// can choose a short form.
	s.rxCompressor.UseWireVersions(chosen)
	s.txCompressor.UseWireVersions(chosen)
	fragmentVersion, _ := chosen.Version(aether.WireVersionFragment)
	s.fragRecv = NewFragmentReceiver(fragmentVersion, 0, false, s.RemotePeerID())
	if !s.finishWireVersions(chosen, nil) {
		// The deadline or a close ended the exchange first.
		if r := s.wireResult.Load(); r != nil && r.err != nil {
			return r.err
		}
		return aether.ErrSessionClosed
	}
	return nil
}

// awaitWireVersions blocks until the preface exchange has ended (wireExchange).
// OpenStream calls it before creating any stream state.
func (s *TCPSession) awaitWireVersions(ctx context.Context) error {
	return s.awaitWire(ctx, s.CloseSignal())
}

// WireVersions returns the set the preface exchange chose (wireExchange.chosenWire).
func (s *TCPSession) WireVersions() aether.NegotiatedWireVersions {
	return s.chosenWire(s.CloseSignal())
}

// readLoop reads Aether frames from the TCP connection and dispatches to streams.
// Delegates the per-byte decode + short/full/batch dispatch to
// aether.ReadNextFrame so the Noise and TCP adapters share one decode
// implementation. Adapter-specific responsibilities stay here:
// structural validation gate + abuse-on-malformed + per-frame logging.
func (s *TCPSession) readLoop() {
	// exitErr carries the real ReadNextFrame failure (or nil on clean
	// EOF) into the deferred CloseWithError, so [SESSION-CLOSE]
	// reason= surfaces the actual transport/decode error instead of a
	// generic "readLoop exited" placeholder that masked the cause. It is the
	// close reason only if this close is the first: a session that has already
	// closed for a reason (failWrite) keeps it, and the conn's close is what ended
	// this read.
	var exitErr error
	defer func() { s.endWith(exitErr) }()
	if err := s.readPreface(); err != nil {
		dbgTCP.Printf("readLoop: preface refused err=%v remote=%s", err, s.RemoteNodeID().Short())
		s.finishWireVersions(aether.NegotiatedWireVersions{}, err)
		// Let this side's own preface reach the peer before the conn closes,
		// so the peer reads both offers and reaches the same refusal rather
		// than a bare end of stream.
		select {
		case <-s.prefaceWritten:
		case <-s.CloseSignal():
		case <-time.After(s.prefaceTimeout):
		}
		exitErr = err
		return
	}
	for {
		frame, _, batch, err := aether.ReadNextFrame(s.conn, s.rxCompressor) // decode-side state
		if err != nil {
			dbgTCP.Printf("readLoop: EXIT err=%v remote=%s", err, s.RemoteNodeID().Short())
			if err != io.EOF {
				exitErr = err
			}
			return
		}
		s.handleRead(frame, batch)
	}
}

// handleRead validates and dispatches what one ReadNextFrame returned, a frame
// or a batch's frames, and then releases the receive compressor's state for each
// of their stream IDs that has no open stream (releaseUnopenedStream).
func (s *TCPSession) handleRead(frame *aether.Frame, batch []*aether.Frame) {
	if batch != nil {
		for _, f := range batch {
			defer s.releaseUnopenedStream(f.StreamID)
		}
	} else {
		defer s.releaseUnopenedStream(frame.StreamID)
	}
	if batch != nil {
		for _, f := range batch {
			// Batched sub-frames are decoded by the short-header
			// decoders (codec_short.go), which skip
			// Frame.Validate() — the same gap the single-frame path
			// guards below. Without a per-sub-frame gate a peer could
			// smuggle unknown Type bytes, oversize Length, or
			// payload/length mismatches into dispatchFrame inside a
			// 0x85 batch AND evade the ReasonMalformedFrame abuse
			// signal. Cross-adapter parity with the Noise adapter's
			// processIncomingFrame batch loop.
			if err := f.Validate(); err != nil {
				dbgTCP.Printf("readLoop: batch sub-frame validate failed: %v", err)
				s.reportAbuse(abuse.ReasonMalformedFrame)
				continue
			}
			s.Health().RecordActivity()
			s.dispatchFrame(f)
		}
		return
	}

	// Structural validation gate — short-header decoders skip
	// Frame.Validate(), so without this check a peer could slip
	// frames with unknown Type bytes or oversize Length straight
	// into the dispatch switch. Cross-adapter parity with the
	// Noise adapter's processIncomingFrame.
	if err := frame.Validate(); err != nil {
		dbgTCP.Printf("readLoop: frame validate failed: %v", err)
		s.reportAbuse(abuse.ReasonMalformedFrame)
		return
	}

	s.Health().RecordActivity()
	dbgTCP.Printf("readLoop: RX type=%d stream=%d len=%d flags=0x%02x", frame.Type, frame.StreamID, frame.Length, frame.Flags)
	s.dispatchFrame(frame)
}

// releaseUnopenedStream drops the receive compressor's state for streamID once a
// frame on it has been handled, when no stream is open under that ID.
// ReadNextFrame records a full header's stream state before the frame is
// checked, so without this every frame the session refuses, drops or finds no
// stream for would leave an entry for the session's life. The control stream,
// 0, keeps its state.
func (s *TCPSession) releaseUnopenedStream(streamID uint64) {
	if streamID == 0 || !s.rxCompressor.HasStream(streamID) {
		return
	}
	s.mu.Lock()
	_, open := s.streams[streamID]
	s.mu.Unlock()
	if !open {
		s.rxCompressor.RemoveStream(streamID)
	}
}

// dispatchFrame routes an incoming frame to the appropriate stream. A frame flagged
// aether.FlagENCRYPTED is refused first, as malformed: its payload is ciphertext and
// tag, and no TCP-family session holds a frame key to open it (SessionKey is nil), so
// handing it on would give a consumer the ciphertext as its message. A frame flagged
// aether.FlagCOMPRESSED has a DEFLATE payload, which is inflated next, under
// decompressPayload's MaxPayloadSize cap, and validated again at its inflated size,
// since Validate leaves a frame's per-type minimum to that size while the flag is set;
// NoiseSession's processIncomingFrame does the same once a sealed frame is open. A
// payload that does not inflate within the cap is refused as malformed. Without the
// inflate, enqueueDelivery would hand the consumer the DEFLATE bytes as its message
// and handleOpen and handleReset would read them as their payloads. The readLoop
// calls it for every frame and every batch sub-frame; a short form carries no flag.
func (s *TCPSession) dispatchFrame(frame *aether.Frame) {
	if frame.Flags.Has(aether.FlagENCRYPTED) {
		dbgTCP.Printf("dispatchFrame: refused an encrypted frame on stream %d: no frame key", frame.StreamID)
		s.reportAbuse(abuse.ReasonMalformedFrame)
		return
	}
	if frame.Flags.Has(aether.FlagCOMPRESSED) {
		inflated, err := decompressPayload(frame.Payload)
		if err != nil {
			dbgTCP.Printf("dispatchFrame: refused a compressed frame on stream %d: %v", frame.StreamID, err)
			s.reportAbuse(abuse.ReasonMalformedFrame)
			return
		}
		frame.Payload = inflated
		frame.Length = uint32(len(inflated))
		frame.Flags = frame.Flags.Clear(aether.FlagCOMPRESSED)
		if err := frame.Validate(); err != nil {
			dbgTCP.Printf("dispatchFrame: refused a compressed frame on stream %d once inflated: %v", frame.StreamID, err)
			s.reportAbuse(abuse.ReasonMalformedFrame)
			return
		}
	}
	// Record stream activity for GC — any frame type counts as
	// activity on its stream (OPEN/DATA/CLOSE/RESET/etc.). This
	// keeps the idle-timeout reset even on control-only flows like
	// keepalive.
	if s.streamGC != nil && frame.StreamID != 0 {
		s.streamGC.RecordActivity(frame.StreamID)
	}
	switch frame.Type {
	case aether.TypeOPEN:
		s.handleOpen(frame)
	case aether.TypeDATA:
		s.deliverToStream(frame)
	case aether.TypeCLOSE:
		s.handleClose(frame)
	case aether.TypeRESET:
		s.handleReset(frame)
	case aether.TypePING:
		s.handlePing(frame)
	case aether.TypePONG:
		s.handlePong(frame)
	case aether.TypeGOAWAY:
		s.handleGoAway(frame)
	case aether.TypeACK, aether.TypeWINDOW, aether.TypeCONGESTION:
		// The transport owns reliability, flow control and congestion on this
		// profile, so nothing here reads what these frames carry.
	case aether.TypePRIORITY:
		s.handlePriority(frame)
	}
}

func (s *TCPSession) deliverToStream(frame *aether.Frame) {
	s.mu.Lock()
	st, ok := s.streams[frame.StreamID]
	// A SYN under the ID of a stream both sides have closed is the peer's next
	// stream: it reopens the ID only after reading this side's CLOSE, and the
	// writeLoop that wrote that CLOSE may not have run frameWritten yet, so the
	// finished stream goes now and the SYN opens the new one. The compressors'
	// state for the ID carries over, since this frame has just refreshed it.
	if ok && frame.Flags.Has(aether.FlagSYN) && st.state.State() == aether.StreamClosed {
		delete(s.streams, frame.StreamID)
		s.releaseStream(frame.StreamID)
		ok = false
	}
	s.mu.Unlock()
	// A SYN frame opens its stream and carries no message (aether.FlagSYN): its
	// payload is the OPEN payload, which handleOpen reads, and a live stream stays
	// as it is, so those bytes never reach its consumer as a message.
	if frame.Flags.Has(aether.FlagSYN) {
		s.handleOpen(frame)
		return
	}
	if !ok {
		dbgTCP.Printf("deliverToStream: no stream for ID=%d, dropping %d bytes", frame.StreamID, frame.Length)
		return // unknown stream, drop
	}
	// A fragment is never delivered as message bytes: the session has no
	// realm, so the buffer refuses it.
	if frame.IsFragment() {
		if st.fragBuf == nil {
			st.fragBuf = NewFragmentBuffer() // a stream built outside the open paths
		}
		_, _, err := st.fragBuf.Add(s.fragRecv, st.streamID, frame.Payload)
		dbgTCP.Printf("deliverToStream: stream %d fragment refused: %v", frame.StreamID, err)
		return
	}
	// Queue the payload for the stream's consumer without waiting
	// (enqueueDelivery), so a slow consumer on this stream never holds the
	// readLoop, which keeps serving gossip, keepalive, control and every other
	// stream; a full queue ends this stream with a typed reset instead. A
	// stream whose receive side ended between the lookup above and this call
	// (a Reset on another goroutine) refuses the payload.
	accepted := st.enqueueDelivery(frame.Payload)
	if accepted {
		// ACK-observe: track metrics (no wire ACK, no retransmit). Runs only
		// on the readLoop, so localSeq stays single-threaded.
		if st.observe != nil {
			seqNo := frame.SeqNo
			if seqNo == 0 {
				st.localSeq++
				seqNo = st.localSeq
			}
			st.observe.RecordReceive(seqNo, len(frame.Payload), time.Now())
		}
		if frame.StreamID == 0 {
			dbgTCP.Printf("deliverToStream: enqueued %d bytes for stream 0 (gossip)", len(frame.Payload))
		}
	} else {
		dbgTCP.Printf("deliverToStream: refused frame for stream %d (%d bytes, receive side ended or delivery queue full)", frame.StreamID, len(frame.Payload))
	}
}

// registerStream performs an atomic check-and-insert for a freshly-constructed
// tcpStream. It returns st when it inserted it, the stream already under the ID when
// there is one (a duplicate), and nil with the refusal otherwise. When
// enforceRemoteCap is true and MaxConcurrentStreams would be exceeded, it sends
// RESET(ResetRefused) and returns nil — the caller drops the frame. The check and
// the map write happen under a single s.mu.Lock so concurrent peer OPENs cannot race
// past the cap. Each cap refusal counts in streamRefused and charges
// abuse.ReasonStreamRefused.
//
// A local open (enforceRemoteCap false) of an ID whose RESET waits for the peer's
// acknowledgment (pendingResets) is refused with aether.ErrDuplicateStreamID: the
// peer may still hold the stream that RESET ends and write DATA under the ID, which
// names no stream, so deliverToStream would hand it to the new one. The check is in
// the same step as the insert, since sendReset records the hold as it takes the old
// stream out. A peer's open is not refused: the peer opens the ID only after it has
// read this side's RESET, and its DATA for the old stream precede that open on the
// byte stream.
func (s *TCPSession) registerStream(st *tcpStream, enforceRemoteCap bool) (*tcpStream, error) {
	s.mu.Lock()
	if existing, ok := s.streams[st.streamID]; ok {
		s.mu.Unlock()
		return existing, nil // duplicate peer OPEN for open stream — return existing
	}
	if _, held := s.pendingResets[st.streamID]; held && !enforceRemoteCap {
		s.mu.Unlock()
		return nil, fmt.Errorf("OpenStream stream=%d: its RESET awaits the peer's acknowledgment: %w", st.streamID, aether.ErrDuplicateStreamID)
	}
	// MaxConcurrentStreams cap applies to BOTH locally-initiated and
	// peer-initiated stream opens. enforceRemoteCap=true means
	// peer-initiated → on refusal, send a RESET so the peer gives up;
	// enforceRemoteCap=false means locally-initiated → return nil and
	// let the caller surface ErrStreamCapExhausted.
	if cap := s.streamCap(); len(s.streams) >= cap {
		s.mu.Unlock()
		atomic.AddUint64(&s.streamRefused, 1)
		s.reportAbuse(abuse.ReasonStreamRefused)
		if enforceRemoteCap {
			s.sendRefused(st.streamID, st.incarnation.Generation)
		}
		return nil, fmt.Errorf("OpenStream cap=%d: %w", cap, aether.ErrStreamCapExhausted)
	}
	s.streams[st.streamID] = st
	s.mu.Unlock()
	// Register with stream GC for idle-timeout tracking — only after
	// the cap check + map insert succeed.
	if s.streamGC != nil {
		s.streamGC.Register(st.streamID)
	}
	return st, nil
}

// sendRefused answers a stream the peer opened and this side will not admit, with
// RESET(ResetRefused), which the peer's handleReset reads as aether.ErrStreamRefused.
// It names the stream by the generation the peer's SYN stated, so it ends that
// stream and no later one under the ID. The ID is held against a local OpenStream
// until the peer acknowledges the refusal, as after sendReset: the peer's DATA
// written behind its SYN may still be on the way. Its callers run on the readLoop
// (handleOpen, registerStream for a peer's open), so the refusal goes to the writeLoop
// through the control queue, and the transmit compressor's state its full header
// records goes once it is written (forgetTransmitState).
func (s *TCPSession) sendRefused(streamID, generation uint64) {
	inc := aether.StreamIncarnation{Generation: generation}
	payload := aether.EncodeResetPayload(aether.ResetPayload{
		Reason:      aether.ResetRefused,
		Incarnation: inc,
	})
	s.mu.Lock()
	s.holdForResetLocked(streamID, inc)
	s.mu.Unlock()
	_ = s.queueControl(&aether.Frame{
		SenderID:   s.LocalPeerID(),
		ReceiverID: s.RemotePeerID(),
		StreamID:   streamID,
		Type:       aether.TypeRESET,
		Length:     uint32(len(payload)),
		Payload:    payload,
	}, func() { s.forgetTransmitState(streamID) })
}

// streamCap is the session's MaxConcurrentStreams, DefaultTCPMaxConcurrentStreams
// when the options leave it unset: registerStream's bound on s.streams and
// holdForResetLocked's on pendingResets.
func (s *TCPSession) streamCap() int {
	if cap := s.opts.MaxConcurrentStreams; cap > 0 {
		return cap
	}
	return DefaultTCPMaxConcurrentStreams
}

// holdForResetLocked records that a RESET this side is about to write under id
// names inc, so registerStream refuses a local OpenStream of id until the peer's
// acknowledgment naming inc comes (resetAcknowledged). A later RESET under the ID
// replaces an earlier one's entry. Past streamCap waiting RESETs, which only a peer
// that acknowledges none of them reaches, the RESET is written with no hold, so such
// a peer cannot grow the map; its own DATA reaching a stream this side opens again is
// that peer's doing, since it can write DATA under any ID. sendReset and sendRefused
// call it, holding s.mu.
func (s *TCPSession) holdForResetLocked(id uint64, inc aether.StreamIncarnation) {
	if s.pendingResets == nil {
		s.pendingResets = make(map[uint64]aether.StreamIncarnation)
	}
	if _, replaced := s.pendingResets[id]; replaced || len(s.pendingResets) < s.streamCap() {
		s.pendingResets[id] = inc
	}
}

// resetAcknowledged takes the peer's acknowledgment of a RESET under id: when it
// names the stream the waiting RESET names, the ID opens to a local OpenStream again.
// With no stream under the ID, the receive compressor's state the acknowledgment's
// full header created goes too, as sendReset's RemoveStream took the stream's, so an
// ID reset and never reused keeps no entry. That state is the ID's last sequence
// number, which the short DATA forms decode against: no DATA frame of a TCP-family
// session sets one (Send writes 0), and the short control form carries its own, so a
// short header from the peer decodes the same without it.
// No quiet time follows, unlike a Noise session's (NoiseSession.resetAcknowledged): the
// peer queues the acknowledgment for its writeLoop only after its stream has left its
// scheduler and s.streams (handleReset), so no frame of that stream can be queued behind
// it, and its one writeLoop writes every frame it had already taken before it takes the
// acknowledgment from the control queue (writeLoop holds the write turn from each
// Dequeue through that frame's write). The byte stream keeps that order, so nothing of
// the old stream follows the acknowledgment. An acknowledgment of an earlier
// RESET under the ID, which a later one replaced, opens nothing. handleReset calls it
// for a RESET flagged aether.FlagACK.
func (s *TCPSession) resetAcknowledged(id uint64, inc aether.StreamIncarnation) {
	s.mu.Lock()
	if held, ok := s.pendingResets[id]; ok && held == inc {
		delete(s.pendingResets, id)
	}
	_, live := s.streams[id]
	s.mu.Unlock()
	if !live {
		s.rxCompressor.RemoveStream(id)
	}
}

// acknowledgeReset answers the peer's RESET under id with a RESET flagged
// aether.FlagACK that names the stream as the RESET did, stating the same reason and
// no counts (aether.ResetPayload), which ends the hold the peer keeps on the ID
// (holdForResetLocked on the peer). handleReset calls it on the readLoop for every
// RESET, whatever it finds, once the stream it ends has left the scheduler, and it
// queues the acknowledgment for the writeLoop (queueControl) rather than writing it, so
// the readLoop goes on reading while the conn is full; the writeLoop writes it behind
// every frame of that stream it had taken (resetAcknowledged on the peer reads that
// order). It is written once: the transport delivers it. Once it is written, the
// transmit compressor's state its full header recorded goes unless a stream holds the
// ID again (forgetTransmitState).
func (s *TCPSession) acknowledgeReset(id uint64, p aether.ResetPayload) {
	payload := aether.EncodeResetPayload(aether.ResetPayload{Reason: p.Reason, Incarnation: p.Incarnation})
	_ = s.queueControl(&aether.Frame{
		SenderID:   s.LocalPeerID(),
		ReceiverID: s.RemotePeerID(),
		StreamID:   id,
		Type:       aether.TypeRESET,
		Flags:      aether.FlagACK,
		Length:     uint32(len(payload)),
		Payload:    payload,
	}, func() { s.forgetTransmitState(id) })
}

// forgetTransmitState drops the transmit compressor's state for id once a frame this
// side wrote for an ID with no stream (an acknowledgment, a refusal, a queued RESET)
// has gone: its full header recorded the state (RecordFullHeader), and an ID reset and
// never reused would otherwise keep the entry for the session's life. A stream that
// holds the ID again by then keeps its state. The writeLoop runs it after the write.
func (s *TCPSession) forgetTransmitState(id uint64) {
	s.mu.Lock()
	_, live := s.streams[id]
	s.mu.Unlock()
	if !live {
		s.txCompressor.RemoveStream(id)
	}
}

// unregisterStream undoes registerStream — removes the stream from the
// session map and the GC tracker. Paired rollback for OpenStream's
// commit/rollback flow when a post-registration step (writeFrame, etc.)
// fails. Idempotent; safe to call even if the stream was never inserted.
func (s *TCPSession) unregisterStream(streamID uint64) {
	s.mu.Lock()
	delete(s.streams, streamID)
	s.mu.Unlock()
	s.releaseStream(streamID)
}

// StreamRefusedCount returns the number of peer-initiated stream opens
// rejected because MaxConcurrentStreams was reached.
func (s *TCPSession) StreamRefusedCount() uint64 {
	return atomic.LoadUint64(&s.streamRefused)
}

// handleOpen admits a stream the peer opened, by an OPEN frame or a DATA frame
// flagged aether.FlagSYN (deliverToStream), which is how OpenStream writes it. A
// payload that is not an OPEN payload, or one stating a generation of zero or above
// aether.MaxStreamGeneration, which names no stream, is refused with
// RESET(ResetRefused) and an abuse charge and keeps no state: the peer has written
// bytes this side cannot read as what the frame says they are. A duplicate leaves
// the stream in place as it is.
func (s *TCPSession) handleOpen(frame *aether.Frame) {
	dbgTCP.Printf("handleOpen: stream=%d", frame.StreamID)
	s.mu.Lock()
	_, live := s.streams[frame.StreamID]
	s.mu.Unlock()
	if live {
		return
	}
	// The payload's InitialCredit is not read: on a byte-stream session the
	// transport owns flow control, and the stream keeps no aether credit.
	payload := aether.DecodeOpenPayload(frame.Payload)
	if len(frame.Payload) != aether.OpenPayloadSize || !aether.ValidStreamGeneration(payload.Generation) {
		atomic.AddUint64(&s.streamRefused, 1)
		s.reportAbuse(abuse.ReasonStreamRefused)
		s.sendRefused(frame.StreamID, payload.Generation)
		return
	}
	candidate := &tcpStream{
		streamID: frame.StreamID,
		config: aether.StreamConfig{
			StreamID:    frame.StreamID,
			Reliability: payload.Reliability,
			Priority:    payload.Priority,
			Dependency:  payload.Dependency,
		},
		session:   s,
		state:     aether.NewStreamStateMachine(),
		recvQ:     s.newQueue(),
		recvDone:  make(chan struct{}),
		fragBuf:   NewFragmentBuffer(),
		observe:   reliability.NewObserveEngine(),
		sendRoom:  semaphore.NewWeighted(flow.CurrentBounds().StreamCredit),
		sendEnded: make(chan struct{}),
	}
	candidate.incarnation = aether.StreamIncarnation{Generation: payload.Generation}
	st, _ := s.registerStream(candidate, true /* enforceRemoteCap */)
	if st == nil {
		dbgTCP.Printf("handleOpen: refused stream=%d (cap reached)", frame.StreamID)
		return
	}
	// registerStream returns the pre-existing stream when a local OpenStream of the
	// ID took it after the check above; only advance state + notify acceptor when
	// we actually inserted, so the same stream is never delivered twice to a waiter
	// / acceptCh.
	if st != candidate {
		return
	}
	recordStreamEvent(st.state, aether.EventRecvOpen)

	s.sched.Register(frame.StreamID, payload.Priority, payload.Dependency)

	s.notifyStreamAccepted(st)
}

// notifyStreamAccepted hands a freshly-accepted stream to the shared
// StreamAcceptor. The acceptor picks between a pinned ByID waiter, a
// per-ID backlog slot, or the internal FIFO that AcceptStream drains.
// Called by handleOpen, the path that produces a remotely-initiated stream.
// Notify's false needs nothing here: the acceptor has already handed the
// stream to refuseUnaccepted.
func (s *TCPSession) notifyStreamAccepted(st *tcpStream) {
	s.acceptor.Notify(st)
}

// refuseUnaccepted ends a stream the peer opened that the acceptor will not hold
// (aether.StreamAcceptorConfig.Refuse): the FIFO is full, its claimed ID's backlog
// is full, or the acceptor has closed. No consumer will ever read it, so it queues
// RESET(ResetRefused), which the opener's Send and Receive read as
// aether.ErrStreamRefused, and takes the stream out of s.streams, the scheduler
// and the stream GC, freeing its slot under the stream cap (queueReset), then ends
// its receive side as Reset does. It runs on the readLoop (handleOpen's Notify) and
// on the acceptor's backlog timer, so the RESET goes through the control queue. What
// its queue holds is thrown away here and its cost leaves the session's ceiling and
// the peer's (recvQueue.discard), not left there for the idle sweep to find:
// Reset keeps it for a reader, and this stream has none; the empty queue then
// leaves endedQueues, where queueReset's trackEnded put it. A TCP-family stream
// keeps no aether credit, so discard's grant is nothing to return (the sweep
// passes no grant on this session either).
func (s *TCPSession) refuseUnaccepted(st aether.Stream) {
	ts, ok := st.(*tcpStream)
	if !ok {
		return
	}
	ts.queueReset(aether.ResetRefused)
	ts.closeRecvOnce()
	ts.recvQ.discard()
	s.forgetEnded(ts.recvQ)
}

// handleClose ends the stream's receive side at the peer's CLOSE: the messages
// queued before it stay in recvQ, and Receive returns them and then io.EOF
// without waiting for a local Close; enqueueDelivery refuses whatever comes
// after it. This side can still Send until its own Close. The stream leaves the
// session here only if this side's CLOSE is already written; otherwise
// frameWritten takes it out after writing that CLOSE. The compressors' state for
// the stream stays until the leave, since this side may still be sending on it.
// A CLOSE naming another stream than the one under the ID (tcpStream.incarnation)
// ends nothing and leaves the compressors' state alone: it is the CLOSE of a stream
// this side has reset, written before the peer read that RESET.
func (s *TCPSession) handleClose(frame *aether.Frame) {
	s.mu.Lock()
	st, ok := s.streams[frame.StreamID]
	if !ok {
		s.mu.Unlock()
		s.txCompressor.RemoveStream(frame.StreamID) // both directional compressors hold per-stream state
		s.rxCompressor.RemoveStream(frame.StreamID)
		return
	}
	if !st.namedBy(aether.DecodeClosePayload(frame.Payload)) {
		s.mu.Unlock()
		return
	}
	recordStreamEvent(st.state, aether.EventRecvFIN)
	left := s.leaveIfEndedLocked(st)
	s.mu.Unlock()

	st.closeRecvOnce()
	if left {
		s.txCompressor.RemoveStream(frame.StreamID)
		s.rxCompressor.RemoveStream(frame.StreamID)
	}
}

// frameWritten is what the writeLoop does after a frame has gone to the conn: a
// DATA frame gives its room back to its stream's Send (releaseSendRoom), and a
// stream's CLOSE, the last frame the stream has in the scheduler because Close
// and Send are ordered by st.mu, lets the stream leave once the peer's CLOSE has
// also come. closeFrame identifies the frame, so a CLOSE of a stream that was
// reset while the writeLoop held it does nothing to a later stream under the ID.
func (s *TCPSession) frameWritten(frame *aether.Frame) {
	s.releaseSendRoom(frame)
	if frame.Type != aether.TypeCLOSE {
		return
	}
	s.mu.Lock()
	st, ok := s.streams[frame.StreamID]
	if !ok || st.closeFrame != frame {
		s.mu.Unlock()
		return
	}
	st.closeWritten = true
	left := s.leaveIfEndedLocked(st)
	s.mu.Unlock()
	if left {
		s.txCompressor.RemoveStream(frame.StreamID)
		s.rxCompressor.RemoveStream(frame.StreamID)
	}
}

// leaveIfEndedLocked takes st out of s.streams, the scheduler and the stream GC
// when both sides have closed it and this side's CLOSE is written, and reports
// whether it did. handleClose and frameWritten call it with s.mu held, whichever
// comes last, and hold it across the release so that an OpenStream of the same ID
// registers after it and keeps its scheduler slot. A consumer still holding the
// stream goes on reading what recvQ holds.
func (s *TCPSession) leaveIfEndedLocked(st *tcpStream) bool {
	if !st.closeWritten || st.state.State() != aether.StreamClosed {
		return false
	}
	delete(s.streams, st.streamID)
	s.releaseStream(st.streamID)
	st.endSend()
	st.recvQ.leftSession()
	s.trackEnded(st.recvQ)
	return true
}

// handleReset ends the stream the peer's RESET names (tcpStream.incarnation). Every
// RESET is acknowledged (acknowledgeReset), what it finds or not, so the peer's hold
// on the ID ends; a RESET flagged aether.FlagACK is that acknowledgment of one of this
// side's (resetAcknowledged) and changes nothing else. A RESET naming another stream
// than the one under the ID, written by the peer before it read this side's own RESET
// of that stream, ends nothing and leaves the compressors' state alone. A RESET for a
// stream this side does not hold crossed this side's RESET of it, or ends a stream this
// side refused.
func (s *TCPSession) handleReset(frame *aether.Frame) {
	payload := aether.DecodeResetPayload(frame.Payload)
	if frame.Flags.Has(aether.FlagACK) {
		s.resetAcknowledged(frame.StreamID, payload.Incarnation)
		return
	}
	s.mu.Lock()
	st, ok := s.streams[frame.StreamID]
	if ok && !st.namedBy(payload.Incarnation) {
		s.mu.Unlock()
		s.acknowledgeReset(frame.StreamID, payload)
		return
	}
	if ok {
		// The peer's reason and the stream's state come first, ahead of the release:
		// the scheduler's dropped frames give their room back to a Send waiting for
		// it, which then reads CanSend and endErr (Receive after the messages recvQ
		// holds, and Send, name it). A refusal (the peer's registerStream cap) is
		// aether.ErrStreamRefused, the peer's full delivery queue (overrun)
		// aether.ErrStreamOverrun, the peer's stream GC reaping the stream as idle
		// aether.ErrStreamTimedOut. Every other reason ends the stream as io.EOF.
		switch payload.Reason {
		case aether.ResetRefused:
			st.setEnd(aether.ErrStreamRefused)
		case aether.ResetFlowCtrl:
			st.setEnd(aether.ErrStreamOverrun)
		case aether.ResetTimeout:
			st.setEnd(aether.ErrStreamTimedOut)
		}
		recordStreamEvent(st.state, aether.EventRecvReset)
		st.endSend()
		delete(s.streams, frame.StreamID)
		s.releaseStream(frame.StreamID)
	}
	s.mu.Unlock()
	// The stream has left s.streams and the scheduler, so no frame of it is queued
	// behind the acknowledgment (sendReset's order, from the peer's side). The
	// transmit compressor's state goes once the acknowledgment is written
	// (acknowledgeReset), the receive side's now.
	s.acknowledgeReset(frame.StreamID, payload)
	s.rxCompressor.RemoveStream(frame.StreamID)
	if ok {
		st.closeRecvOnce()
		st.recvQ.peerEnded()
		s.trackEnded(st.recvQ)
	}
}

// releaseStream idempotently unregisters streamID from the scheduler
// and stream GC. Parity with NoiseSession.releaseStream — gives every
// teardown path one helper to call instead of duplicating the pair. Callers
// may hold s.mu: neither takes it, and StreamGC runs its reset outside its lock.
// Frames the scheduler drops here give their room back, which lets a Send waiting
// on it find the stream has ended.
func (s *TCPSession) releaseStream(streamID uint64) {
	dropped, _ := s.sched.Unregister(streamID)
	for _, frame := range dropped {
		s.releaseSendRoom(frame)
	}
	if s.streamGC != nil {
		s.streamGC.Unregister(streamID)
	}
}

// releaseSendRoom gives back the room a frame took on its stream's sendRoom, once.
// A frame Send did not charge (a CLOSE) has none.
func (s *TCPSession) releaseSendRoom(frame *aether.Frame) {
	if v, ok := s.queuedFrames.LoadAndDelete(frame); ok {
		q := v.(queuedFrame)
		q.st.sendRoom.Release(q.cost)
	}
}

// closedError is what Send and Receive return for a closed session: the typed reason
// when the session could not write (aether.ErrSessionWriteFailed), since a message
// Send accepted may be among what was lost, and aether.ErrSessionClosed otherwise.
func (s *TCPSession) closedError() error {
	if err := s.CloseErr(); errors.Is(err, aether.ErrSessionWriteFailed) {
		return err
	}
	return aether.ErrSessionClosed
}

// controlHandler returns a ControlFrameHandler bound to this session's
// scheduler, health monitor and control queue, for PING, PONG and PRIORITY. Its
// writer is queueControlFrame because the readLoop runs it: a PONG goes to the
// writeLoop and the readLoop goes on reading. It has no window to serve: this
// session's dispatchFrame never calls HandleWindowUpdate, the one method that
// reads ConnWindow.
// WakeScheduler is false because the TCP writeLoop runs on a 2 ms
// ticker rather than blocking on Consume, so no writer waits for a wake.
func (s *TCPSession) controlHandler() *aether.ControlFrameHandler {
	return &aether.ControlFrameHandler{
		HealthMon:         s.Health(),
		Sched:             s.sched,
		Writer:            s.queueControlFrame,
		Sender:            s.LocalPeerID(),
		Receiver:          s.RemotePeerID(),
		KeepaliveStreamID: s.layout.Keepalive,
		WakeScheduler:     false,
	}
}

func (s *TCPSession) handlePing(frame *aether.Frame) {
	s.controlHandler().HandlePing(frame)
}

func (s *TCPSession) handlePong(frame *aether.Frame) {
	s.controlHandler().HandlePong(frame)
}

func (s *TCPSession) handleGoAway(frame *aether.Frame) {
	aether.HandleGoAwayFrame(s.CloseWithError, s.RemoteNodeID().Short(), "TCP", frame)
}

func (s *TCPSession) handlePriority(frame *aether.Frame) {
	s.controlHandler().HandlePriority(frame)
}

// DeliveryStats exposes the session's receive-path delivery counters to
// the consumer that sums a session's stats; cross-adapter parity with
// NoiseSession.DeliveryStats. The
// returned pointer is stable for the session's lifetime — callers can
// sample Delivered / Dropped / Backpressure / BytesDropped via Load()
// at monitoring cadence without holding any session lock.
func (s *TCPSession) DeliveryStats() *DeliveryStats {
	return &s.deliveryStats
}

// writeLoop reads from the scheduler and writes frames to the TCP connection.
// When multiple frames are queued, they're batched into a single write (0x85).
// A short ticker (2ms) provides batching window — gives the scheduler a
// chance to accumulate frames for coalescing — but the loop also consumes
// the wake channel so it serves bursty traffic with minimal latency. The
// readLoop's answers (control) wake it too, and it writes them ahead of the
// scheduler's frames on each turn (writeControl).
//
// A write that fails ends the session (failWrite): sessionWriter has already
// retried a temporary error, and the transport carries frames in one sequence with
// no retransmit, so the frame is lost and the conn's framing may be cut mid-frame.
//
// The loop holds the write turn from its Dequeue until the frames it took are
// written, so a frame written straight through writeFrame never overtakes one the
// scheduler has handed out: a frame still in the scheduler when its stream leaves it
// is dropped (releaseStream), and one already taken is on the conn before the next
// writeFrame. sendReset's RESET and OpenStream's SYN rely on that to come after every
// frame of the stream before them under the ID, and the control queue's entries are
// taken only between those turns, so handleReset's acknowledgment, queued once the
// stream it ends has left the scheduler, comes after every frame of that stream.
// failWrite runs after the turn is released, since the close path writes through
// writeFrame.
func (s *TCPSession) writeLoop() {
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	wake := s.sched.WakeCh()
	for {
		var first *controlWrite
		select {
		case <-s.CloseSignal():
			return
		case <-ticker.C:
		case <-wake:
		case c := <-s.control:
			first = &c
		}
		if first != nil || len(s.control) > 0 {
			if !s.writeControl(first) {
				return
			}
		}
		if !s.writeScheduled() {
			return
		}
	}
}

// writeControl writes first and what else the control queue holds, up to its room,
// under one write turn, then runs each entry's after with the turn released, since an
// after may write (the abuse close's RESETs). It reports false once the loop is to
// stop: the session closed, or a write failed and ended it (failWrite).
func (s *TCPSession) writeControl(first *controlWrite) bool {
	if s.takeWriteTurn(context.Background()) != nil {
		return false
	}
	var afters []func()
	next := first
	for n := 0; n < cap(s.control); n++ {
		if next == nil {
			select {
			case c := <-s.control:
				next = &c
			default:
			}
			if next == nil {
				break
			}
		}
		if next.frame != nil {
			if err := s.encodeFrameLocked(next.frame); err != nil {
				s.releaseWriteTurn()
				dbgTCP.Printf("writeLoop: control write err=%v stream=%d", err, next.frame.StreamID)
				s.failWrite(err)
				return false
			}
		}
		if next.after != nil {
			afters = append(afters, next.after)
		}
		next = nil
	}
	s.releaseWriteTurn()
	for _, after := range afters {
		after()
	}
	return true
}

// writeScheduled takes the scheduler's next frame, or a batch of them, and writes it
// under one write turn held from the Dequeue through the write (writeLoop's order). It
// reports false once the loop is to stop.
func (s *TCPSession) writeScheduled() bool {
	if s.takeWriteTurn(context.Background()) != nil {
		return false
	}
	frame, _ := s.sched.Dequeue()
	// isProbe is irrelevant for the TCP transport — TCP has its own
	// kernel-level flow control and aether's cwnd is not enforced
	// here. The signature is the scheduler's, kept consistent so a
	// single call site doesn't have to special-case Dequeue per
	// transport.
	if frame == nil {
		s.releaseWriteTurn()
		return true
	}
	if hook := s.afterDequeue.Load(); hook != nil {
		(*hook)(frame)
	}

	// Check for batch opportunity — coalesce up to 16 queued frames whose
	// payloads together stay within batchBytes (coalesce).
	// Skip batching when the head frame is stream-0 (gossip): gossip
	// frames are already ~64KB max-size chunks, so batching gains
	// nothing in compression but extends the write turn and HoL-
	// blocks stream-1 (RPC). Releasing the turn after every gossip
	// frame lets stream-1 interleave instead of waiting for a 16-
	// frame snapshot burst to drain. Skipping stream-0 batching
	// gives per-frame fairness on the one shared write turn; a
	// writeLoop per class would give the same without the per-frame
	// release.
	// A batch is itself a short form (0x85), so only a session whose
	// grammar has the short forms coalesces.
	// writes holds what this turn puts on the conn, in order: each entry a batch of
	// two or more frames, or one frame written on its own.
	writes := [][]*aether.Frame{{frame}}
	if s.opts.HeaderComp && s.txCompressor.ShortForms() && frame.StreamID != 0 && s.sched.Len() > 0 {
		batch, beyond := s.coalesce(frame)
		writes[0] = batch
		if beyond != nil {
			writes = append(writes, []*aether.Frame{beyond})
		}
	}

	var err error
	for _, w := range writes {
		if len(w) > 1 {
			if _, err = s.txCompressor.EncodeBatch(s.out, w); err != nil { // encode-side state
				dbgTCP.Printf("writeLoop: batch err=%v count=%d", err, len(w))
				break
			}
			continue
		}
		f := w[0]
		if s.opts.FrameLogging || f.StreamID == 0 {
			dbgTCP.Printf("writeLoop: TX stream=%d type=%d seq=%d len=%d",
				f.StreamID, f.Type, f.SeqNo, f.Length)
		}
		if err = s.encodeFrameLocked(f); err != nil {
			dbgTCP.Printf("writeLoop: writeFrame err=%v stream=%d", err, f.StreamID)
			break
		}
	}
	s.releaseWriteTurn()
	if err != nil {
		s.failWrite(err)
		return false
	}
	for _, w := range writes {
		for _, written := range w {
			s.frameWritten(written)
		}
	}
	return true
}

// coalesce takes from the scheduler the frames that join head in one batch: up to 16
// in all, while their payloads together stay within batchBytes. A frame it takes that
// would carry the batch past batchBytes comes back apart as beyond, for writeScheduled
// to write on its own right after the batch under the same write turn, since a frame
// taken from the scheduler is on the conn before the turn is given up (writeLoop's
// order). A turn therefore holds the conn for at most batchBytes and one frame more.
func (s *TCPSession) coalesce(head *aether.Frame) (batch []*aether.Frame, beyond *aether.Frame) {
	batch = []*aether.Frame{head}
	size := len(head.Payload)
	for size < s.batchBytes && len(batch) < 16 && s.sched.Len() > 0 {
		next, _ := s.sched.Dequeue()
		if next == nil {
			break
		}
		if size+len(next.Payload) > s.batchBytes {
			return batch, next
		}
		batch = append(batch, next)
		size += len(next.Payload)
	}
	return batch, nil
}

// queueControl hands frame to the writeLoop through the control queue and returns at
// once while the queue has room, so a readLoop caller goes on reading; after runs once
// the frame is written, with the write turn released. On a full queue it waits for
// room or the session's close. On a closed session it queues nothing and answers
// aether.ErrSessionClosed: the writeLoop has stopped.
func (s *TCPSession) queueControl(frame *aether.Frame, after func()) error {
	select {
	case <-s.CloseSignal():
		return aether.ErrSessionClosed
	default:
	}
	select {
	case s.control <- controlWrite{frame: frame, after: after}:
		return nil
	case <-s.CloseSignal():
		return aether.ErrSessionClosed
	}
}

// queueControlFrame is queueControl with nothing to run after the write: the
// aether.FrameWriter of the readLoop's control handler (PONG) and of the abuse
// tracker's GOAWAY.
func (s *TCPSession) queueControlFrame(frame *aether.Frame) error {
	return s.queueControl(frame, nil)
}

// closeBehindControl is the abuse tracker's close: it queues the session's close behind
// the GOAWAY the tracker has just queued, so the peer reads why before the conn ends,
// and the reporter, the readLoop for most abuse, does not wait on the conn. A peer that
// reads nothing keeps the close waiting until the session's keepalive lets it go.
func (s *TCPSession) closeBehindControl(err error) error {
	if qerr := s.queueControl(nil, func() { _ = s.CloseWithError(err) }); qerr != nil {
		return s.CloseWithError(err)
	}
	return nil
}

// takeWriteTurn waits for the write turn under ctx: it answers ctx's error when ctx
// ends first, and closedError when the session closes while it waits, so a writer
// behind a write the conn holds returns at its own context's end and none waits on a
// closed session. A free turn is taken whatever the session's state, so the RESETs
// CloseWithError writes still reach a conn that takes them.
func (s *TCPSession) takeWriteTurn(ctx context.Context) error {
	select {
	case s.writeTurn <- struct{}{}:
		return nil
	default:
	}
	select {
	case s.writeTurn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-s.CloseSignal():
		return s.closedError()
	}
}

// releaseWriteTurn gives the write turn back; the holder calls it once per take.
func (s *TCPSession) releaseWriteTurn() {
	<-s.writeTurn
}

// writeFrame serializes and writes a single frame to the TCP connection.
// With opts.HeaderComp it takes a short form when the TX Compressor admits
// one, which it does only on a session whose chosen set has frame.short.
func (s *TCPSession) writeFrame(frame *aether.Frame) error {
	return s.writeFrameCtx(context.Background(), frame)
}

// writeFrameCtx is writeFrame under the caller's context: it waits for the write turn
// under ctx, and its write gives up at ctx's end while no byte of the frame has reached
// the conn (sessionWriter.beginFrame), answering ctx's error with the session open and
// its framing whole. Once part of the frame is on the conn the frame is written whole.
// Ping, OpenStream's SYN and GoAway write through it. Its failure path runs with the
// turn released, because the close path's own frame writes take the turn.
func (s *TCPSession) writeFrameCtx(ctx context.Context, frame *aether.Frame) error {
	if err := s.takeWriteTurn(ctx); err != nil {
		return err
	}
	s.out.beginFrame(ctx)
	err := s.encodeFrameLocked(frame)
	s.out.endFrame()
	s.releaseWriteTurn()
	if err != nil && s.out.failed() {
		s.failWrite(err)
	}
	return err
}

// encodeFrameLocked encodes frame onto the conn; the caller holds the write turn
// (writeFrameCtx, writeControl, and writeScheduled across its Dequeue).
func (s *TCPSession) encodeFrameLocked(frame *aether.Frame) error {
	if s.opts.HeaderComp {
		// All encoding goes through the TX-side compressor state (txCompressor).
		// Control frames: PING/PONG/CLOSE/RESET → 4 bytes
		if s.txCompressor.ShouldCompressControl(frame) {
			_, err := s.txCompressor.EncodeControlShort(s.out, frame)
			return err
		}
		// ACK frames → 11 bytes (lite) or 3+N (full)
		if s.txCompressor.ShouldCompressACK(frame) {
			_, err := s.txCompressor.EncodeACKShort(s.out, frame)
			return err
		}
		// DATA frames → 6-9 bytes
		if s.txCompressor.ShouldCompressData(frame) {
			if frame.Length <= 127 {
				_, err := s.txCompressor.EncodeDataShortVar(s.out, frame)
				return err
			}
			_, err := s.txCompressor.EncodeDataShort(s.out, frame)
			return err
		}
	}

	// Full frame: discriminator and 50-byte header.
	_, err := aether.EncodeFrame(s.out, frame)
	if err == nil {
		s.txCompressor.RecordFullHeader(frame) // encode-side state
	}
	return err
}

// failWrite ends the session on a write that failed (aether.ErrSessionWriteFailed). A
// frame the encoder refused before any byte reached the conn ends it too: the frame
// was accepted and it is lost. CloseWithError writes through writeFrame in turn, which
// its own once-only gate leaves harmless.
func (s *TCPSession) failWrite(err error) {
	s.endWith(fmt.Errorf("%w: %w", aether.ErrSessionWriteFailed, err))
}

// ────────────────────────────────────────────────────────────────────────────
// Session interface implementation
// ────────────────────────────────────────────────────────────────────────────

func (s *TCPSession) OpenStream(ctx context.Context, cfg aether.StreamConfig) (aether.Stream, error) {
	select {
	case <-s.CloseSignal():
		if err := s.wireRefusal(); err != nil {
			return nil, err
		}
		return nil, s.closedError()
	default:
	}
	// No stream exists before the wire versions are chosen: a refused peer
	// returns the refusal here and the session holds nothing to tear down.
	if err := s.awaitWireVersions(ctx); err != nil {
		return nil, err
	}

	st := &tcpStream{
		streamID:  cfg.StreamID,
		config:    cfg,
		session:   s,
		state:     aether.NewStreamStateMachine(),
		recvQ:     s.newQueue(),
		recvDone:  make(chan struct{}),
		fragBuf:   NewFragmentBuffer(),
		observe:   reliability.NewObserveEngine(),
		sendRoom:  semaphore.NewWeighted(flow.CurrentBounds().StreamCredit),
		sendEnded: make(chan struct{}),
		incarnation: aether.StreamIncarnation{
			Generation:   s.streamGenerations.Add(1),
			WriterOpened: true,
		},
	}
	recordStreamEvent(st.state, aether.EventSendOpen)

	// Locally-initiated open. registerStream(false) enforces the
	// MaxConcurrentStreams cap but skips the peer-side RESET. Surface
	// the typed sentinel ErrStreamCapExhausted so pool/dispatch
	// callers can detect cap-hit via errors.Is and back off rather
	// than closing the session.
	// registerStream has a tri-state return — nil with its refusal on
	// cap-hit (aether.ErrStreamCapExhausted) or on an ID whose RESET awaits
	// the peer's acknowledgment (aether.ErrDuplicateStreamID), the
	// PRE-EXISTING stream when cfg.StreamID is still live in s.streams
	// (duplicate), or st on a fresh insert. A duplicate must not proceed
	// with the detached, never-mapped st: the rollback defer below would
	// delete the live map entry, RegisterWithClass would overwrite its
	// scheduler slot, and inbound DATA would route to the original stream
	// while the returned st's recvQ never fills. Compare identity and
	// error out — matching handleOpen's `st != candidate` guard — BEFORE
	// the rollback defer is armed so no cleanup touches the pre-existing
	// stream.
	registered, refused := s.registerStream(st, false)
	if registered == nil {
		return nil, refused
	}
	if registered != st {
		// Duplicate still-live StreamID (e.g. a pool recycling an ID
		// before the prior stream closed). The pre-existing stream is
		// untouched; never return a detached, dead stream.
		return nil, fmt.Errorf("OpenStream stream=%d: %w", cfg.StreamID, aether.ErrDuplicateStreamID)
	}

	// committed flips to true after every post-registration step succeeds.
	// Until then, the deferred rollback unwinds every side-effect that
	// registerStream + scheduler.Register + writeFrame installed. A (nil, err) return that left the map entry and the GC and
	// scheduler registrations in place would
	// leave a stream no caller holds in s.streams until the stream GC's idle
	// sweep resets it, counted against MaxConcurrentStreams by registerStream
	// the whole while.
	committed := false
	defer func() {
		if committed {
			return
		}
		s.unregisterStream(cfg.StreamID)
		st.closeRecvOnce()
	}()

	// Propagate cfg.LatencyClass — parity with the noise adapter so a
	// caller's explicit class isn't silently dropped to ClassBULK.
	// ClassUnset (zero value) → DefaultLatencyClass(streamID).
	classOpen := cfg.LatencyClass
	if classOpen == aether.ClassUnset {
		classOpen = aether.DefaultLatencyClass(cfg.StreamID)
	}
	s.sched.RegisterWithClass(cfg.StreamID, cfg.Priority, cfg.Dependency, classOpen)

	// The stream opens with a DATA frame flagged aether.FlagSYN, whose payload is
	// the OPEN payload (reliability, priority, dependency, generation); the peer's
	// handleOpen decodes it to configure the stream and name it. Its InitialCredit is
	// zero, the value that states no aether stream credit: on a byte-stream session
	// the transport owns flow control, and handleOpen does not read the field.
	openPayload := aether.EncodeOpenPayload(aether.OpenPayload{
		Reliability: cfg.Reliability,
		Priority:    cfg.Priority,
		Dependency:  cfg.Dependency,
		Generation:  st.incarnation.Generation,
	})
	frame := &aether.Frame{
		SenderID:   s.LocalPeerID(),
		ReceiverID: s.RemotePeerID(),
		StreamID:   cfg.StreamID,
		Type:       aether.TypeDATA,
		Flags:      aether.FlagSYN,
		Length:     uint32(len(openPayload)),
		Payload:    openPayload,
	}
	if err := s.writeFrameCtx(ctx, frame); err != nil {
		return nil, fmt.Errorf("send SYN+DATA: %w", err)
	}

	committed = true
	return st, nil
}

// AcceptStream delegates to the shared aether.StreamAcceptor, which owns
// the FIFO channel and the per-StreamID dispatch for every adapter. See
// stream_acceptor.go for the underlying drain order (waiter → backlog
// → FIFO).
func (s *TCPSession) AcceptStream(ctx context.Context) (aether.Stream, error) {
	dbgTCP.Printf("AcceptStream: waiting...")
	st, err := s.acceptor.Accept(ctx)
	if err == nil {
		if ts, ok := st.(*tcpStream); ok {
			dbgTCP.Printf("AcceptStream: got stream=%d", ts.streamID)
		}
	} else if werr := s.wireRefusal(); werr != nil {
		return nil, werr
	}
	return st, err
}

// AcceptStreamByID delegates to the shared aether.StreamAcceptor. See
// the Session interface comment + stream_acceptor.go for the
// architectural rationale — the per-StreamID dispatch lives in the
// root aether package so the Noise, TCP, and QUIC adapters share one
// implementation rather than each maintaining its own copy.
func (s *TCPSession) AcceptStreamByID(ctx context.Context, streamID uint64) (aether.Stream, error) {
	st, err := s.acceptor.AcceptByID(ctx, streamID)
	if err != nil {
		if werr := s.wireRefusal(); werr != nil {
			return nil, werr
		}
	}
	return st, err
}

// Identity / Capabilities / Protocol accessors are promoted from the
// embedded *BaseSession. Ping is below.

// Ping sends a PING frame and waits for inbound activity (PONG or any
// other frame) before reporting RTT. Delegates to
// aether.WaitForActivityPing for the polling loop — see that helper
// for the zombie-session detection rationale. The PING is written under ctx
// (writeFrameCtx), so a keepalive probe on a conn that takes nothing returns at
// its context's end and counts as unanswered (aether.RunKeepalive).
func (s *TCPSession) Ping(ctx context.Context) (time.Duration, error) {
	return aether.WaitForActivityPing(ctx, s.Health(), s.CloseSignal(), func(seqNo uint32) error {
		return s.writeFrameCtx(ctx, &aether.Frame{
			SenderID:   s.LocalPeerID(),
			ReceiverID: s.RemotePeerID(),
			StreamID:   s.layout.Keepalive,
			Type:       aether.TypePING,
			SeqNo:      seqNo,
		})
	})
}

// GoAway writes GOAWAY(reason, message) to the peer under ctx (writeFrameCtx).
func (s *TCPSession) GoAway(ctx context.Context, reason aether.GoAwayReason, message string) error {
	write := func(frame *aether.Frame) error { return s.writeFrameCtx(ctx, frame) }
	return aether.SendGoAway(write, s.LocalPeerID(), s.RemotePeerID(), s.layout.Control, reason, message)
}

func (s *TCPSession) Close() error {
	return s.CloseWithError(nil)
}

func (s *TCPSession) CloseWithError(err error) error {
	if !s.SignalClose() {
		return nil
	}
	if err != nil {
		s.SetCloseErr(err)
	}
	// A close before the preface exchange ended ends it, releasing every
	// waiter and stopping the deadline timer.
	s.finishWireVersions(aether.NegotiatedWireVersions{}, aether.ErrSessionClosed)
	s.leavePeerMemory(s.RemoteNodeID())
	// Capture the caller chain so the FIRST closer in a close
	// cascade is identifiable. Frame 0 is this closure, 1 is
	// CloseWithError; frames 2-5 are the actual callers — readLoop
	// defer, stall detector, idle watchdog, the ORBTR dedup/multipath
	// layer, or transport accept-full.
	callerChain := aether.CaptureCallerChain(2, 4)
	// Log EVERY close, including a clean nil Close: the dedup/multipath
	// layer above closes a losing session with a nil error, and a log of
	// error closes alone would show only the readLoop-exit close that
	// follows on the peer, not the close that started the churn. The
	// callers= chain names whoever triggered the close.
	reason := "clean(nil)"
	if err != nil {
		reason = err.Error()
	}
	log.Printf("[SESSION-CLOSE] %s peer=%s reason=%q callers=%s",
		s.Protocol(), s.RemoteNodeID().Short(), reason, callerChain)
	if s.tickStop != nil {
		// Non-blocking close: housekeepingTick watches both this
		// and the BaseSession close-signal so either signal stops it.
		select {
		case <-s.tickStop:
		default:
			close(s.tickStop)
		}
	}
	if s.streamGC != nil {
		s.streamGC.Stop()
	}
	// Release any AcceptStreamByID waiters and unparked backlog
	// streams so blocked callers return ErrSessionClosed instead of
	// deadlocking. Backlog streams are reset because their config /
	// recvQ is otherwise orphaned — nobody else will ever pick
	// them up after close. The acceptor surfaces drained backlog
	// streams; the adapter calls Reset because the transport-
	// specific teardown lives here.
	if s.acceptor != nil {
		for _, st := range s.acceptor.Close() {
			_ = st.Reset(aether.ResetCancel)
		}
	}
	// The session has ended for every caller (SignalClose above). A conn the
	// peer or the listener has closed already answers an error here that
	// leaves the caller nothing to do, so the close error is dropped and
	// CloseWithError answers nil for every session it ends.
	_ = s.conn.Close()
	return nil
}

// endWith closes the session for a cause found inside it: a stalled or idle
// peer, a failed write, a refused or timed-out preface, the read loop's end.
// CloseWithError answers nil for every session it ends, so there is no result
// for these callers to act on.
func (s *TCPSession) endWith(cause error) {
	_ = s.CloseWithError(cause)
}

// housekeepingTick runs the protocol-agnostic periodic maintenance
// that NoiseSession's reliabilityTick does (minus the Noise-specific
// reliability work). Two concerns per tick:
//
//  1. **Idle session eviction** — session with no inbound activity for
//     `opts.SessionIdleTimeout` is closed so goroutines + memory are
//     reclaimed. Matches the Noise adapter's policy exactly.
//  2. **Keepalive nudge** — TCP relies on native keepalive which the
//     OS usually has tuned to hours; we don't reimplement it here,
//     but RecordActivity gets called on every incoming frame so the
//     idle check above stays accurate under real traffic.
//
// Runs on a 10s cadence — idle eviction is not latency-sensitive, and
// a 10s tick means we pay under ~1 µs/sec in aggregate. Exits on
// session close.
func (s *TCPSession) housekeepingTick() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.CloseSignal():
			return
		case <-s.tickStop:
			return
		case <-ticker.C:
			idle := s.opts.SessionIdleTimeout
			if idle <= 0 {
				idle = aether.DefaultSessionIdleTimeout
			}
			if time.Since(s.Health().LastActivity()) > idle {
				dbgTCP.Printf("session idle timeout (%s) — closing", idle)
				s.endWith(fmt.Errorf("session idle timeout (%s)", idle))
				return
			}
			s.sweepEnded(time.Now(), nil)
		}
	}
}

// reportAbuse records a peer misbehaviour event. Delegates to the
// shared AbuseTracker, which handles the registry Record +
// threshold-breaker GoAway + close. Safe to call at high frequency —
// the decay model means transient events are forgiven.
func (s *TCPSession) reportAbuse(r abuse.Reason) {
	s.abuseTracker.Report(r)
}

// PeerAbuseScore returns the remote peer's current decayed score (0
// when no events recorded or when the tracker has no registry).
func (s *TCPSession) PeerAbuseScore() float64 {
	score, _ := s.abuseTracker.PeerScore()
	return score
}

// SetAbuseScoreRegistry swaps the per-session registry for a shared
// one — for cross-session operator dashboards. Signature takes
// `interface{}` to satisfy `aether.AbuseScoreCapable` without an
// import cycle; returns false when the registry type doesn't match.
func (s *TCPSession) SetAbuseScoreRegistry(r interface{}) bool {
	return s.abuseTracker.SetRegistry(r)
}

// LastActivity / IdleTimeout / IsClosed / ConnectionID / Health /
// Protocol / Capabilities all come from the embedded *BaseSession.

func (s *TCPSession) SessionKey() []byte      { return nil } // TLS provides encryption
func (s *TCPSession) CongestionWindow() int64 { return 0 }   // TCP handles congestion
func (s *TCPSession) Metrics() aether.SessionMetrics {
	_, avg := s.Health().RTT()
	s.mu.Lock()
	streamCount := len(s.streams)
	observeData := make(map[uint64]aether.StreamObserveData, len(s.streams))
	for id, st := range s.streams {
		if st.observe != nil {
			m := st.observe.Metrics()
			observeData[id] = aether.StreamObserveData{
				PacketsReceived:      m.PacketsReceived,
				BytesReceived:        m.BytesReceived,
				HighestSeqNo:         m.HighestSeqNo,
				GapCount:             m.GapCount,
				ReorderCount:         m.ReorderCount,
				MaxReorderDistance:   m.MaxReorderDistance,
				LossEstimatePermille: m.LossEstimatePermille,
				JitterUs:             m.JitterUs,
			}
		}
	}
	s.mu.Unlock()
	return aether.SessionMetrics{
		RTT:           avg,
		ActiveStreams: streamCount,
		StreamObserve: observeData,
		// TCP/WS/gRPC have no reliability engine, so only StreamRefused
		// applies. Other security counters live on the Noise path.
		StreamRefused: s.StreamRefusedCount(),
		PingsReceived: s.Health().PingsReceived(),
	}
}

// ────────────────────────────────────────────────────────────────────────────
// tcpStream — aether.Stream implementation
// ────────────────────────────────────────────────────────────────────────────

func (st *tcpStream) StreamID() uint64            { return st.streamID }
func (st *tcpStream) Config() aether.StreamConfig { return st.config }
func (st *tcpStream) IsOpen() bool                { return st.state.IsOpen() }

func (st *tcpStream) Conn() net.Conn {
	st.connOnce.Do(func() { st.connView = NewStreamConn(st) })
	return st.connView
}

func (st *tcpStream) Send(ctx context.Context, data []byte) error {
	totalLen := len(data)

	// A message keeps its boundary, arriving as one Receive(). The
	// fragment envelope that would split one larger than the class
	// MaxFrameSize into interleavable frames needs the session's realm, and a
	// TCPSession has none (fragRecv), so every message travels as one DATA
	// frame. The byte stream carries a frame of any length up to
	// aether.MaxPayloadSize, which the peer's ReadNextFrame also enforces, and
	// the peer's delivery queue (enqueueDelivery) takes one of at most the
	// bounds profile's stream credit, its entry cost included, so a larger
	// message fails here, typed and with the stream still open, where the peer's
	// queue would end the stream. A message above MaxFrameSize holds the write
	// loop for its whole length.
	// TODO: when a byte-stream session's identity binds a mesh realm, split a
	// message above MaxFrameSize with SplitMessage as NoiseSession does, so
	// other streams interleave with it.
	if totalLen > aether.MaxPayloadSize {
		return fmt.Errorf("stream %d: %w: %d bytes, one frame carries at most %d",
			st.streamID, ErrPayloadTooLarge, totalLen, aether.MaxPayloadSize)
	}
	if credit := flow.CurrentBounds().StreamCredit; messageCredit(int64(totalLen)) > credit {
		return fmt.Errorf("stream %d: %w: %d bytes and the %d B entry cost, the peer's delivery queue holds at most %d",
			st.streamID, ErrPayloadTooLarge, totalLen, recvQueueEntryCost, credit)
	}

	// The room is taken before st.mu, since a wait holding it would stop Close.
	cost := messageCredit(int64(totalLen))
	if err := st.awaitSendRoom(ctx, cost); err != nil {
		return err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.state.CanSend() {
		st.sendRoom.Release(cost)
		if st.streamID == 0 {
			dbgTCP.Printf("Send: stream 0 cannot send (state=%s)", st.state.State())
		}
		return st.endError(fmt.Errorf("stream %d: cannot send (state=%s)", st.streamID, st.state.State()))
	}
	// The writeLoop has stopped on a closed session, so a frame queued now would
	// never be written.
	select {
	case <-st.session.CloseSignal():
		st.sendRoom.Release(cost)
		return st.session.closedError()
	default:
	}
	frame := &aether.Frame{
		SenderID:   st.session.LocalPeerID(),
		ReceiverID: st.session.RemotePeerID(),
		StreamID:   st.streamID,
		Type:       aether.TypeDATA,
		Length:     uint32(totalLen),
		Payload:    data,
	}
	st.session.queuedFrames.Store(frame, queuedFrame{st: st, cost: cost})
	if !st.queueFrame(frame) {
		// A RESET has taken the stream out of the session ahead of its state.
		st.session.releaseSendRoom(frame)
		return st.endError(fmt.Errorf("stream %d: cannot send (reset)", st.streamID))
	}

	if st.streamID == 0 {
		dbgTCP.Printf("Send: enqueued %d bytes for stream 0 (gossip), schedLen=%d", totalLen, st.session.sched.QueueLen(0))
	}
	return nil
}

// Receive returns the next whole message the readLoop queued on recvQ
// (enqueueDelivery). What recvQ holds comes first, one message per call, whatever
// has ended: after closeRecvOnce has closed recvDone it returns the stream's end
// once recvQ is empty, io.EOF or the typed reason endErr records
// (aether.ErrStreamOverrun, aether.ErrStreamRefused, aether.ErrStreamTimedOut;
// aether.ErrStreamOverrun too for
// a consumer returning to messages recvMemory discarded), and after the session
// closed it returns that close once recvQ is empty, so a message delivered before
// either end is not lost behind it.
func (st *tcpStream) Receive(ctx context.Context) ([]byte, error) {
	for {
		if data, _, ok := st.recvQ.pop(); ok {
			return data, nil
		}
		select {
		case <-st.recvQ.wake:
		case <-st.recvDone:
			if data, _, ok := st.recvQ.pop(); ok {
				return data, nil
			}
			if st.recvQ.discardedMessages() {
				st.setEnd(aether.ErrStreamOverrun)
			}
			return nil, st.endError(io.EOF)
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-st.session.CloseSignal():
			if data, _, ok := st.recvQ.pop(); ok {
				return data, nil
			}
			return nil, st.session.closedError()
		}
	}
}

// Close ends this side's sending: it queues CLOSE behind every DATA this stream
// has queued, in the scheduler, whose per-stream order the one writeLoop writes
// to the conn, so the peer's Receive sees all of it and then the end. It returns
// without waiting for the write, and the stream leaves the session once CLOSE is
// written and the peer's CLOSE has come (frameWritten, handleClose). A message
// the peer sends after this still reaches Receive. A repeated Close, or a Close
// after a reset, has nothing to say to the peer and returns nil. On a closed
// session it returns aether.ErrSessionClosed: nothing will write the CLOSE.
func (st *tcpStream) Close() error {
	s := st.session
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := st.state.Transition(aether.EventSendFIN); err != nil {
		return nil
	}
	select {
	case <-s.CloseSignal():
		return s.closedError()
	default:
	}
	payload := aether.EncodeClosePayload(st.incarnation)
	frame := &aether.Frame{
		SenderID:   s.LocalPeerID(),
		ReceiverID: s.RemotePeerID(),
		StreamID:   st.streamID,
		Type:       aether.TypeCLOSE,
		Length:     uint32(len(payload)),
		Payload:    payload,
	}
	s.mu.Lock()
	st.closeFrame = frame
	s.mu.Unlock()
	if !st.queueFrame(frame) {
		// A RESET has taken the stream out of the session: it ended both halves, so
		// there is nothing to close, and a Close after a reset returns nil.
		return nil
	}
	return nil
}

// queueFrame puts one of this stream's frames in the scheduler and reports whether
// it did, which it does only while s.streams holds this stream under its ID. The
// check and the Enqueue are one step under s.mu, the lock sendReset and handleReset
// take the stream out under, so a Send or Close that passed its state check before a
// RESET queues nothing behind it, and nothing of this stream reaches the scheduler
// slot of a later stream under the ID. Send and Close call it holding st.mu.
func (st *tcpStream) queueFrame(frame *aether.Frame) bool {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.streams[st.streamID]; !ok || cur != st {
		return false
	}
	return s.sched.Enqueue(st.streamID, frame)
}

// Reset abandons the stream from this side: it writes RESET(reason) and takes the
// stream out of the session (sendReset, which also frees the compressors'
// per-stream state the stream would otherwise hold for the session's life), then
// ends the receive side, after which Receive returns what recvQ holds and then
// the stream's end (io.EOF unless endErr records a typed reason). A direct Reset,
// the stream GC's idle reap and CloseWithError's reset of unaccepted streams all
// come here.
func (st *tcpStream) Reset(reason aether.ResetReason) error {
	err := st.sendReset(reason)
	st.closeRecvOnce()
	return err
}

func (st *tcpStream) SetPriority(weight uint8, dependency uint64) {
	st.session.sched.SetWeight(st.streamID, weight)
}

// Ensure interfaces are satisfied at compile time.
var _ aether.Session = (*TCPSession)(nil)
var _ aether.AbuseScoreCapable = (*TCPSession)(nil)
var _ aether.IdleEvictable = (*TCPSession)(nil)
var _ aether.WireVersionsReporter = (*TCPSession)(nil)
var _ aether.Stream = (*tcpStream)(nil)
