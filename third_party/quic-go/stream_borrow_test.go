package quic

import (
	"bytes"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
)

type streamBorrowSender struct{ completed atomic.Int32 }

func (*streamBorrowSender) onHasConnectionData()                                                {}
func (*streamBorrowSender) onHasStreamData(protocol.StreamID, *SendStream)                      {}
func (*streamBorrowSender) onHasStreamControlFrame(protocol.StreamID, streamControlFrameGetter) {}
func (s *streamBorrowSender) onStreamCompleted(protocol.StreamID)                               { s.completed.Add(1) }

func newBorrowTestStream() *ReceiveStream {
	rtt := &utils.RTTStats{}
	conn := newConnectionFlowController(1<<30, 1<<30, nil, rtt, utils.DefaultLogger)
	flow := newStreamFlowController(0, conn, 1<<30, 1<<30, 0, rtt, utils.DefaultLogger)
	return newReceiveStream(0, &streamBorrowSender{}, flow)
}

func queueBorrowData(t *testing.T, s *ReceiveStream, offset int, data []byte, done func()) {
	t.Helper()
	if err := s.flowController.UpdateHighestReceived(protocol.ByteCount(offset+len(data)), false, monotime.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.frameQueue.Push(data, protocol.ByteCount(offset), done); err != nil {
		t.Fatal(err)
	}
}

func TestStreamBorrowBatchLifecycle(t *testing.T) {
	s := newBorrowTestStream()
	var released [20]int
	for i := 19; i >= 0; i-- {
		i := i
		data := bytes.Repeat([]byte{byte(i)}, 128)
		queueBorrowData(t, s, i*128, data, func() { released[i]++; clear(data) })
	}
	s.finalOffset = 20 * 128
	var buffers [32][]byte
	n, err := s.ReadBorrowed(buffers[:])
	if n != 16 || err != nil {
		t.Fatalf("first: %d %v", n, err)
	}
	for i, data := range buffers[:n] {
		if len(data) != 128 || data[0] != byte(i) || cap(data) != len(data) || released[i] != 0 {
			t.Fatalf("invalid segment %d", i)
		}
	}
	s.CancelRead(7)
	for i := range n {
		if released[i] != 0 {
			t.Fatal("cancel released borrowed data")
		}
	}
	s.ReleaseReadBorrowed()
	s.ReleaseReadBorrowed()
	for i := range n {
		if released[i] != 1 {
			t.Fatalf("release %d: %d", i, released[i])
		}
	}
}

func TestStreamBorrowReadSwitchAndFIN(t *testing.T) {
	s := newBorrowTestStream()
	var released int
	queueBorrowData(t, s, 0, []byte("abcdef"), func() { released++ })
	queueBorrowData(t, s, 6, []byte("ghij"), func() { released++ })
	s.finalOffset = 10
	prefix := make([]byte, 2)
	if n, err := s.Read(prefix); n != 2 || err != nil || string(prefix) != "ab" {
		t.Fatalf("read %d %v %q", n, err, prefix)
	}
	var buffers [16][]byte
	n, err := s.ReadBorrowed(buffers[:])
	if n != 2 || !errors.Is(err, io.EOF) || string(buffers[0]) != "cdef" || string(buffers[1]) != "ghij" || released != 0 {
		t.Fatalf("borrow %d %v released=%d", n, err, released)
	}
	s.ReleaseReadBorrowed()
	if released != 2 {
		t.Fatalf("released=%d", released)
	}
	if n, err := s.Read(prefix); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("EOF %d %v", n, err)
	}
	if s.sender.(*streamBorrowSender).completed.Load() != 1 {
		t.Fatal("completion count")
	}
}

func TestStreamBorrowEmptyFINAndDeadline(t *testing.T) {
	s := newBorrowTestStream()
	s.finalOffset = 0
	var buffers [16][]byte
	if n, err := s.ReadBorrowed(buffers[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("empty FIN: %d %v", n, err)
	}
	if s.borrowedReadActive || len(s.readOnce) != 0 {
		t.Fatal("empty FIN retained lease")
	}
	s = newBorrowTestStream()
	s.SetReadDeadline(time.Now().Add(-time.Second))
	if n, err := s.ReadBorrowed(buffers[:]); n != 0 || !errors.Is(err, errDeadline) {
		t.Fatalf("deadline %d %v", n, err)
	}
	s.SetReadDeadline(time.Time{})
	queueBorrowData(t, s, 0, []byte("ok"), nil)
	if n, err := s.ReadBorrowed(buffers[:]); n != 1 || err != nil || string(buffers[0]) != "ok" {
		t.Fatalf("retry %d %v", n, err)
	}
	s.ReleaseReadBorrowed()
}

func TestStreamBorrowResetReliableBoundary(t *testing.T) {
	s := newBorrowTestStream()
	var released int
	queueBorrowData(t, s, 0, []byte("abcdefghij"), func() { released++ })
	if err := s.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 0, ErrorCode: 9, FinalSize: 10, ReliableSize: 4}, monotime.Now()); err != nil {
		t.Fatal(err)
	}
	var buffers [16][]byte
	n, err := s.ReadBorrowed(buffers[:])
	var reset *StreamError
	if n != 1 || !errors.As(err, &reset) || string(buffers[0]) != "abcd" || released != 0 {
		t.Fatalf("reset %d %v %q", n, err, buffers[0])
	}
	s.ReleaseReadBorrowed()
	if released != 1 {
		t.Fatal("missing release")
	}
	if n, err := s.ReadBorrowed(buffers[:]); n != 0 || !errors.As(err, &reset) {
		t.Fatalf("after reset %d %v", n, err)
	}
}

func TestStreamBorrowSerializesReaders(t *testing.T) {
	s := newBorrowTestStream()
	var released int
	queueBorrowData(t, s, 0, []byte("data"), func() { released++ })
	var buffers [16][]byte
	if n, err := s.ReadBorrowed(buffers[:]); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	done := make(chan error, 1)
	go func() { var b [1]byte; _, err := s.Read(b[:]); done <- err }()
	s.closeForShutdown(io.ErrClosedPipe)
	select {
	case <-done:
		t.Fatal("Read passed outstanding lease")
	case <-time.After(10 * time.Millisecond):
	}
	if released != 0 || string(buffers[0]) != "data" {
		t.Fatal("shutdown released lease")
	}
	s.ReleaseReadBorrowed()
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Read blocked after release")
	}
}

func TestStreamBorrowNoPerReadAllocation(t *testing.T) {
	s := newBorrowTestStream()
	var data [1200]byte
	var buffers [16][]byte
	var released int
	done := func() { released++ }
	allocs := testing.AllocsPerRun(1000, func() {
		s.currentFrame = data[:]
		s.currentFrameDone = done
		s.currentFrameIsLast = false
		s.readPosInFrame = 0
		n, err := s.ReadBorrowed(buffers[:])
		if n != 1 || err != nil {
			panic("borrow failed")
		}
		s.ReleaseReadBorrowed()
	})
	if allocs != 0 || released != 1001 {
		t.Fatalf("allocs=%v released=%d", allocs, released)
	}
}

func TestStreamBorrowDuplicateAndOverlap(t *testing.T) {
	s := newBorrowTestStream()
	plain := bytes.Repeat([]byte("0123456789abcdef"), 300)
	var released [4]int
	queue := func(i, start, end int) {
		data := bytes.Clone(plain[start:end])
		queueBorrowData(t, s, start, data, func() { released[i]++; clear(data) })
	}
	queue(0, 1600, 3200)
	queue(1, 0, 2000)
	queue(2, 800, 2400)
	queue(3, 2800, 4800)
	s.finalOffset = protocol.ByteCount(len(plain))
	var segments [16][]byte
	n, err := s.ReadBorrowed(segments[:])
	if !errors.Is(err, io.EOF) || !bytes.Equal(bytes.Join(segments[:n], nil), plain) {
		t.Fatalf("overlap: n=%d err=%v", n, err)
	}
	s.ReleaseReadBorrowed()
	for i, count := range released {
		if count != 1 {
			t.Fatalf("frame %d released %d times", i, count)
		}
	}
	queueBorrowData(t, s, 0, bytes.Clone(plain), func() { released[0]++ })
	if n, err := s.ReadBorrowed(segments[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("duplicate delivered: %d %v", n, err)
	}
	if released[0] != 2 || s.borrowedReadActive || len(s.readOnce) != 0 {
		t.Fatal("duplicate retained data or lease")
	}
}
