//go:build linux

package zx279133sec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func borrowMock(t testing.TB, slots int, keySize int) (*hwGCM, *Device) {
	t.Helper()
	block, err := aes.NewCipher(bytes.Repeat([]byte{7}, keySize))
	if err != nil {
		t.Fatal(err)
	}
	sw, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	const slotSize = 4096
	arena, err := syscall.Mmap(-1, 0, slots*slotSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open("/dev/null", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		syscall.Munmap(arena)
		t.Fatal(err)
	}
	d := &Device{fd: fd, arena: arena, info: Info{SlotSize: slotSize, ArenaSize: uint32(len(arena))}, slotPool: make(chan uint32, slots), slotUsed: make([]atomic.Bool, slots), drained: make(chan struct{})}
	for i := 0; i < slots; i++ {
		d.slotPool <- uint32(i * slotSize)
	}
	d.batcher = newBatchCoalescer(slots, func(ops []Op) (bool, error) {
		for i := range ops {
			op := &ops[i]
			src := d.arena[op.DataOff : op.DataOff+op.PayloadLen+gcmTagSize]
			aad := d.arena[op.AADOff : op.AADOff+uint32(op.AADLen)]
			_, err := sw.Open(src[:0], op.IV[:12], src, aad)
			if err != nil {
				op.Status = -1
			} else {
				op.Status = 0
			}
		}
		return true, nil
	})
	g := &hwGCM{dev: d, sw: sw, sessID: 1, minHWBytes: 512}
	t.Cleanup(func() {
		if refs := d.state.Load() &^ closingBit; refs != 0 {
			t.Errorf("leaked device refs: %d", refs)
			return
		}
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return g, d
}

func TestBorrowedGCM(t *testing.T) {
	for _, keySize := range []int{16, 24, 32} {
		t.Run(fmt.Sprint(keySize), func(t *testing.T) {
			g, d := borrowMock(t, 2, keySize)
			var lease PlaintextLease
			var nonce [12]byte
			aad := []byte("quic-short-header")
			for _, size := range []int{0, 64, 511, 512, 1200, 1350, 4096} {
				plain := bytes.Repeat([]byte{byte(size)}, size)
				ct := g.sw.Seal(nil, nonce[:], plain, aad)
				dst := make([]byte, 0, len(ct))
				got, err := g.OpenBorrowed(dst, nonce[:], ct, aad, &lease)
				if err != nil || !bytes.Equal(got, plain) {
					t.Fatalf("size %d: %v", size, err)
				}
				wantBorrow := size >= 512 && size < 4096
				if lease.Active() != wantBorrow {
					t.Fatalf("size %d: active=%v", size, lease.Active())
				}
				if wantBorrow && (cap(got) != len(got) || &got[0] != &d.arena[lease.offset+maxInlineAAD]) {
					t.Fatal("plaintext was not arena-backed and capacity-limited")
				}
				lease.Release()
				lease.Release()
				bad := append([]byte(nil), ct...)
				bad[len(bad)-1] ^= 1
				got, err = g.OpenBorrowed(dst[:0], nonce[:], bad, aad, &lease)
				if err == nil || got != nil || lease.Active() {
					t.Fatalf("authenticated plaintext escaped on failure: %v", err)
				}
				if len(d.slotPool) != 2 || d.state.Load() != 0 {
					t.Fatal("slot leak")
				}
			}
		})
	}
}

func TestBorrowedGCMExhaustionAndErrors(t *testing.T) {
	g, d := borrowMock(t, 2, 16)
	plain := bytes.Repeat([]byte{3}, 1200)
	nonce := make([]byte, 12)
	ct := g.sw.Seal(nil, nonce, plain, nil)
	before := SnapshotTelemetry().Borrow
	var leases [3]PlaintextLease
	for i := range leases {
		got, err := g.OpenBorrowed(make([]byte, 0, len(ct)), nonce, ct, nil, &leases[i])
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("open %d: %v", i, err)
		}
		if leases[i].Active() != (i < 2) {
			t.Fatal("unexpected borrow state")
		}
	}
	ResetTelemetry()
	if SnapshotTelemetry().Borrow.Active != before.Active+2 {
		t.Fatal("reset lost outstanding leases")
	}
	for i := range leases {
		leases[i].Release()
		leases[i].Release()
	}
	after := SnapshotTelemetry().Borrow
	if after.Active != before.Active || after.Acquired-before.Acquired != 2 || after.Released-before.Released != 2 {
		t.Fatalf("unbalanced leases: before=%+v after=%+v", before, after)
	}
	d.batcher = newBatchCoalescer(2, func([]Op) (bool, error) { return false, errors.New("ioctl failed") })
	var lease PlaintextLease
	got, err := g.OpenBorrowed(make([]byte, 0, len(ct)), nonce, ct, nil, &lease)
	if err != nil || !bytes.Equal(got, plain) || lease.Active() {
		t.Fatalf("ioctl fallback: %v", err)
	}
	ct[len(ct)-1] ^= 1
	got, err = g.OpenBorrowed(nil, nonce, ct, nil, &lease)
	if err == nil || got != nil || lease.Active() {
		t.Fatal("ioctl failure bypassed authentication")
	}
	g.closed.Store(true)
	ct[len(ct)-1] ^= 1
	got, err = g.OpenBorrowed(make([]byte, 0, len(ct)), nonce, ct, nil, &lease)
	if err != nil || !bytes.Equal(got, plain) || lease.Active() {
		t.Fatal("closed-session fallback failed")
	}
}

func TestBorrowedGCMDeviceClose(t *testing.T) {
	g, d := borrowMock(t, 1, 16)
	plain := bytes.Repeat([]byte{9}, 1200)
	nonce := make([]byte, 12)
	ct := g.sw.Seal(nil, nonce, plain, nil)
	var lease PlaintextLease
	got, err := g.OpenBorrowed(nil, nonce, ct, nil, &lease)
	if err != nil || !lease.Active() {
		t.Fatalf("borrow: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- d.Close() }()
	deadline := time.Now().Add(time.Second)
	for d.state.Load()&closingBit == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-done:
		t.Fatalf("device unmapped live plaintext: %v", err)
	default:
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("close changed live plaintext")
	}
	lease.Release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("close failed to drain")
	}
}

func TestBorrowedGCMConcurrent(t *testing.T) {
	g, _ := borrowMock(t, 4, 32)
	before := SnapshotTelemetry().Borrow.Active
	var wg sync.WaitGroup
	for id := 0; id < 16; id++ {
		id := id
		wg.Add(1)
		go func() {
			defer wg.Done()
			plain := bytes.Repeat([]byte{byte(id)}, 1200)
			var nonce [12]byte
			nonce[0] = byte(id)
			ct := g.sw.Seal(nil, nonce[:], plain, nil)
			dst := make([]byte, 0, len(ct))
			var lease PlaintextLease
			for i := 0; i < 100; i++ {
				got, err := g.OpenBorrowed(dst, nonce[:], ct, nil, &lease)
				if err != nil || !bytes.Equal(got, plain) {
					t.Errorf("concurrent open: %v", err)
				}
				lease.Release()
			}
		}()
	}
	wg.Wait()
	if SnapshotTelemetry().Borrow.Active != before {
		t.Fatal("outstanding leases after concurrency test")
	}
}

func TestBorrowedGCMAllocations(t *testing.T) {
	g, _ := borrowMock(t, 1, 16)
	plain := bytes.Repeat([]byte{5}, 1200)
	nonce := make([]byte, 12)
	ct := g.sw.Seal(nil, nonce, plain, nil)
	dst := make([]byte, 0, len(ct))
	var lease PlaintextLease
	copied := testing.AllocsPerRun(1000, func() {
		if _, err := g.Open(dst, nonce, ct, nil); err != nil {
			panic(err)
		}
	})
	borrowed := testing.AllocsPerRun(1000, func() {
		if _, err := g.OpenBorrowed(dst, nonce, ct, nil, &lease); err != nil {
			panic(err)
		}
		lease.Release()
	})
	if borrowed > copied {
		t.Fatalf("borrowed=%g copied=%g allocations/packet", borrowed, copied)
	}
	t.Logf("borrowed=%g copied=%g allocations/packet", borrowed, copied)
}
