package quic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
)

type datagramDropLogger struct {
	utils.Logger
	message string
}

func (*datagramDropLogger) Debug() bool { return true }
func (l *datagramDropLogger) Debugf(format string, args ...any) {
	l.message = fmt.Sprintf(format, args...)
}

func TestDatagramReceiveOwnership(t *testing.T) {
	for _, size := range []int{0, 64, 512, 1200} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			payload := bytes.Repeat([]byte{0x7b}, size)
			encoded, err := (&wire.DatagramFrame{DataLenPresent: true, Data: payload}).Append(nil, protocol.Version1)
			if err != nil {
				t.Fatal(err)
			}
			parser := wire.NewFrameParser(true, false, false)
			frame, n, err := parser.ParseDatagramFrame(wire.FrameType(encoded[0]), encoded[1:], protocol.Version1)
			if err != nil || n != len(encoded)-1 {
				t.Fatalf("parse: n=%d err=%v", n, err)
			}
			owned := frame.Data
			clear(encoded)
			q := newDatagramQueue(func() {}, utils.DefaultLogger)
			q.HandleDatagramFrame(frame)
			if frame.Data != nil {
				t.Fatal("frame retained transferred data")
			}
			got, err := q.Receive(context.Background())
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("receive mismatch: err=%v", err)
			}
			if size > 0 && &got[0] != &owned[0] {
				t.Fatal("receive queue copied owned data")
			}
		})
	}
}

func TestDatagramReceiveFullQueue(t *testing.T) {
	logger := &datagramDropLogger{Logger: utils.DefaultLogger}
	q := newDatagramQueue(func() {}, logger)
	for i := range maxDatagramRcvQueueLen {
		f := &wire.DatagramFrame{Data: []byte{byte(i)}}
		q.HandleDatagramFrame(f)
		if f.Data != nil {
			t.Fatal("queued frame retained data")
		}
	}
	dropped := &wire.DatagramFrame{Data: make([]byte, 1200)}
	q.HandleDatagramFrame(dropped)
	if dropped.Data != nil || len(q.rcvQueue) != maxDatagramRcvQueueLen {
		t.Fatal("full queue ownership / bound violated")
	}
	if logger.message != "Discarding received DATAGRAM frame (1200 bytes payload)" {
		t.Fatal(logger.message)
	}
	for i := range maxDatagramRcvQueueLen {
		got, err := q.Receive(context.Background())
		if err != nil || len(got) != 1 || got[0] != byte(i) {
			t.Fatalf("queue order at %d: %x %v", i, got, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := q.Receive(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("empty queue after overflow: %v", err)
	}
}

func TestDatagramReceiveCloseAndConcurrent(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	var wg sync.WaitGroup
	for worker := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 16 {
				f := &wire.DatagramFrame{Data: []byte{byte(worker*16 + i)}}
				q.HandleDatagramFrame(f)
				if f.Data != nil {
					t.Error("concurrent transfer retained data")
				}
			}
		}()
	}
	wg.Wait()
	closed := errors.New("closed during receive")
	q.CloseWithError(closed)
	seen := make(map[byte]bool)
	for range 64 {
		data, err := q.Receive(context.Background())
		if err != nil || len(data) != 1 || seen[data[0]] {
			t.Fatalf("drain: data=%x err=%v", data, err)
		}
		seen[data[0]] = true
	}
	if _, err := q.Receive(context.Background()); !errors.Is(err, closed) {
		t.Fatalf("close error: %v", err)
	}
	waiting := newDatagramQueue(func() {}, utils.DefaultLogger)
	result := make(chan error, 1)
	go func() { _, err := waiting.Receive(context.Background()); result <- err }()
	waiting.CloseWithError(closed)
	if err := <-result; !errors.Is(err, closed) {
		t.Fatal(err)
	}
}

func TestDatagramReceiveCopyOverride(t *testing.T) {
	t.Setenv("ZXSEC_QUIC_DATAGRAM_COPY", "1")
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	payload := []byte("owned payload")
	f := &wire.DatagramFrame{Data: payload}
	q.HandleDatagramFrame(f)
	got, err := q.Receive(context.Background())
	if err != nil || !bytes.Equal(got, payload) || f.Data != nil || &got[0] == &payload[0] {
		t.Fatalf("copy override: %q %v", got, err)
	}
}

func TestDatagramReceiveAllocations(t *testing.T) {
	q := newDatagramQueue(func() {}, utils.DefaultLogger)
	storage := make([][]byte, 1)
	payload := make([]byte, 1200)
	measure := func(copyBeforeEnqueue bool) float64 {
		return testing.AllocsPerRun(1000, func() {
			q.rcvQueue = storage[:0]
			data := payload
			if copyBeforeEnqueue {
				data = make([]byte, len(payload))
				copy(data, payload)
			}
			f := wire.DatagramFrame{Data: data}
			q.HandleDatagramFrame(&f)
			if f.Data != nil || len(q.rcvQueue) != 1 {
				panic("invalid ownership transfer")
			}
		})
	}
	owned, copied := measure(false), measure(true)
	if owned != 0 || copied != owned+1 {
		t.Fatalf("allocations/packet: owned=%g copied=%g", owned, copied)
	}
	t.Logf("allocations/packet at enqueue: owned=%g copied=%g", owned, copied)
}
