package quic

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/sagernet/quic-go/internal/handshake"
	"github.com/sagernet/quic-go/internal/protocol"
	"zte/zx279133sec"
)

type arenaTestSendConn struct {
	sendConn
	writes [][]byte
	sizes  []uint16
	fail   error
}

func (c *arenaTestSendConn) Write(p []byte, size uint16, _ protocol.ECN) error {
	c.writes = append(c.writes, bytes.Clone(p))
	c.sizes = append(c.sizes, size)
	return c.fail
}

func TestArenaQueuePacketBoundaries(t *testing.T) {
	conn := &arenaTestSendConn{}
	q := &sendQueue{conn: conn}
	b := &packetBuffer{Data: []byte("abcdefghi"), arenaCount: 3}
	b.arenaPackets[0] = arenaPacket{start: 0, end: 4}
	b.arenaPackets[1] = arenaPacket{start: 4, end: 7}
	b.arenaPackets[2] = arenaPacket{start: 7, end: 9}
	if err := q.writeEntry(queueEntry{buf: b}); err != nil {
		t.Fatal(err)
	}
	if len(conn.writes) != 3 || string(conn.writes[0]) != "abcd" || string(conn.writes[1]) != "efg" || string(conn.writes[2]) != "hi" {
		t.Fatal("datagram boundaries changed")
	}
	conn.writes = nil
	if err := q.writeEntry(queueEntry{buf: b, gsoSize: 4}); err != nil {
		t.Fatal(err)
	}
	if len(conn.writes) != 1 || string(conn.writes[0]) != "abcdefghi" {
		t.Fatal("GSO batch split")
	}
}

func TestArenaQueueFailureDrainsBuffers(t *testing.T) {
	failure := errors.New("socket closed")
	conn := &arenaTestSendConn{fail: failure}
	q := newSendQueue(conn).(*sendQueue)
	var buffers [sendQueueCapacity]*packetBuffer
	for i := range buffers {
		buffers[i] = getPacketBuffer()
		buffers[i].Data = append(buffers[i].Data, byte(i))
		q.Send(buffers[i], 0, protocol.ECNUnsupported)
	}
	if err := q.Run(); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	for _, b := range buffers {
		if b.refCount != 0 {
			t.Fatal("failed queue retained buffer")
		}
	}
	if len(q.queue) != 0 {
		t.Fatal("failed queue not drained")
	}
	late := getPacketBuffer()
	q.Send(late, 0, protocol.ECNUnsupported)
	if late.refCount != 0 || len(q.queue) != 0 {
		t.Fatal("send after stop leaked buffer")
	}
	q.Close()
}

func TestArenaQueueCloseDrainsBuffers(t *testing.T) {
	conn := &arenaTestSendConn{}
	q := newSendQueue(conn).(*sendQueue)
	var buffers [sendQueueCapacity]*packetBuffer
	for i := range buffers {
		buffers[i] = getPacketBuffer()
		buffers[i].Data = append(buffers[i].Data, byte(i))
		q.Send(buffers[i], 0, protocol.ECNUnsupported)
	}
	done := make(chan error, 1)
	go func() { done <- q.Run() }()
	q.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(conn.writes) != sendQueueCapacity {
		t.Fatal("close discarded queued packets")
	}
	for _, b := range buffers {
		if b.refCount != 0 {
			t.Fatal("close retained buffer")
		}
	}
}

type arenaAbortTestSealer struct {
	handshake.ArenaShortHeaderSealer
	aborts int
}

func (s *arenaAbortTestSealer) AbortSealArena(*zx279133sec.SealArena) { s.aborts++ }

func TestArenaHardwareQueueOwnership(t *testing.T) {
	aead, err := zx279133sec.FastNewAESGCM(bytes.Repeat([]byte{31}, 16))
	if err != nil {
		t.Fatal(err)
	}
	if closer, ok := aead.(io.Closer); ok {
		defer closer.Close()
	}
	arena, ok := aead.(zx279133sec.ArenaSealingAEAD)
	if !ok {
		if os.Getenv("ZXSEC_REQUIRE_HW") == "1" {
			t.Fatal("SEC arena unavailable")
		}
		t.Skip("SEC arena unavailable")
	}
	before := zx279133sec.SealArenaTelemetry()
	newBuffer := func() *packetBuffer {
		b := arenaBufferPool.Get().(*packetBuffer)
		if !arena.TryAcquireSealArena(&b.arena) {
			t.Fatal("SEC slot unavailable")
		}
		b.refCount = 1
		b.Data = b.arena.Bytes()[:1200]
		for i := range b.Data {
			b.Data[i] = byte(i)
		}
		b.arenaCount = 1
		b.arenaPackets[0] = arenaPacket{start: 0, end: len(b.Data)}
		return b
	}
	for _, fail := range []bool{false, true} {
		failure := errors.New("socket failure")
		conn := &arenaTestSendConn{}
		if fail {
			conn.fail = failure
		}
		q := newSendQueue(conn).(*sendQueue)
		var buffers [sendQueueCapacity]*packetBuffer
		var memory [sendQueueCapacity][]byte
		for i := range buffers {
			buffers[i] = newBuffer()
			memory[i] = buffers[i].Data
			q.Send(buffers[i], 0, protocol.ECNUnsupported)
		}
		if fail {
			if err := q.Run(); !errors.Is(err, failure) {
				t.Fatal(err)
			}
		} else {
			done := make(chan error, 1)
			go func() { done <- q.Run() }()
			q.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		for i, b := range buffers {
			if b.arena.Active() || b.refCount != 0 || !bytes.Equal(memory[i], make([]byte, len(memory[i]))) {
				t.Fatal("queue retained slot or plaintext")
			}
		}
		if fail {
			late := newBuffer()
			q.Send(late, 0, protocol.ECNUnsupported)
			if late.arena.Active() {
				t.Fatal("stopped queue retained slot")
			}
			q.Close()
		}
	}
	b := newBuffer()
	memory := b.arena.Bytes()
	for i := range memory {
		memory[i] = 0x5a
	}
	b.Data = b.Data[:0]
	sealer := &arenaAbortTestSealer{}
	b.arenaSealer = sealer
	b.Release()
	if sealer.aborts != 1 || !bytes.Equal(memory, make([]byte, len(memory))) {
		t.Fatal("aborted serialization retained plaintext")
	}
	after := zx279133sec.SealArenaTelemetry()
	if after["active"] != before["active"] ||
		after["acquired"].(uint64)-before["acquired"].(uint64) != after["released"].(uint64)-before["released"].(uint64) {
		t.Fatal("hardware arena lease imbalance")
	}
	t.Log("hardware slots returned after close, socket failure, late send and serialization abort")
}
