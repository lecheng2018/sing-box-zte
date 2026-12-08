//go:build linux

package zx279133sec

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
)

func TestBorrowedBatchIOCTLFailure(t *testing.T) {
	g, d := borrowMock(t, MaxBorrowedBatch, 16)
	plain := bytes.Repeat([]byte{0x6d}, 1350)
	var batch BorrowedBatch
	batch.Count = MaxBorrowedBatch
	var ciphertexts [MaxBorrowedBatch][]byte
	for i := 0; i < batch.Count; i++ {
		p := &batch.Packets[i]
		binary.BigEndian.PutUint64(p.Nonce[4:], uint64(i+1))
		p.AAD = []byte("quic-header")
		p.Ciphertext = g.sw.Seal(nil, p.Nonce[:], plain, p.AAD)
		if i == batch.Count-1 {
			p.Ciphertext[len(p.Ciphertext)-1] ^= 1
		}
		ciphertexts[i] = bytes.Clone(p.Ciphertext)
	}
	before := SnapshotTelemetry().Borrow
	if !g.TryOpenBorrowedBatch(&batch) {
		t.Fatal("batch submission not attempted")
	}
	if len(d.slotPool) != MaxBorrowedBatch || d.state.Load() != 0 {
		t.Fatal("failed ioctl retained slots or references")
	}
	for i := 0; i < batch.Count; i++ {
		p := &batch.Packets[i]
		if p.Ready || p.Plaintext != nil || p.Err != nil || p.Lease.Active() {
			t.Fatal("failed ioctl exposed a prepared result")
		}
		if !bytes.Equal(p.Ciphertext, ciphertexts[i]) {
			t.Fatal("failed ioctl changed input ciphertext")
		}
		start := i*int(d.info.SlotSize) + maxInlineAAD
		if !bytes.Equal(d.arena[start:start+len(plain)], make([]byte, len(plain))) {
			t.Fatal("failed ioctl retained potential plaintext")
		}
		var lease PlaintextLease
		got, err := g.OpenBorrowed(make([]byte, 0, len(p.Ciphertext)), p.Nonce[:], p.Ciphertext, p.AAD, &lease)
		if i == batch.Count-1 {
			if err == nil || got != nil || lease.Active() {
				t.Fatal("fallback exposed unauthenticated plaintext")
			}
		} else if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("single packet fallback %d: %v", i, err)
		}
		lease.Release()
	}
	batch.Reset()
	batch.Reset()
	after := SnapshotTelemetry().Borrow
	if after.Active != before.Active || after.Acquired-before.Acquired != after.Released-before.Released {
		t.Fatal("ioctl failure fallback leaked leases")
	}
}

func TestBorrowedBatchHardware(t *testing.T) {
	for _, keySize := range []int{16, 24, 32} {
		a, err := NewAESGCM(bytes.Repeat([]byte{byte(keySize)}, keySize))
		if err != nil {
			t.Fatal(err)
		}
		g, ok := a.(*hwGCM)
		if !ok {
			if os.Getenv("ZXSEC_REQUIRE_HW") == "1" {
				t.Fatal("SEC unavailable")
			}
			t.Skip("SEC unavailable")
		}
		t.Cleanup(func() { g.Close() })
		before := SnapshotTelemetry().Borrow
		var b BorrowedBatch
		plain := bytes.Repeat([]byte{0x73}, 1350)
		fill := func(bad int) {
			b.Reset()
			b.Count = MaxBorrowedBatch
			for i := 0; i < b.Count; i++ {
				p := &b.Packets[i]
				binary.BigEndian.PutUint64(p.Nonce[4:], uint64(i+1))
				p.AAD = []byte("quic-header")
				p.Ciphertext = g.sw.Seal(nil, p.Nonce[:], plain, p.AAD)
				if i == bad {
					p.Ciphertext[len(p.Ciphertext)-1] ^= 1
				}
			}
		}
		for bad := -1; bad < MaxBorrowedBatch; bad++ {
			fill(bad)
			if !g.TryOpenBorrowedBatch(&b) {
				t.Fatal("batch not submitted")
			}
			for i := 0; i < b.Count; i++ {
				p := &b.Packets[i]
				if !p.Ready {
					t.Fatal("missing completion")
				}
				if i == bad {
					if p.Err == nil || p.Plaintext != nil || p.Lease.Active() {
						t.Fatal("bad tag exposed plaintext")
					}
				} else if p.Err != nil || !p.Lease.Active() || !bytes.Equal(p.Plaintext, plain) {
					t.Fatalf("valid packet %d: %v", i, p.Err)
				}
			}
			b.Reset()
			b.Reset()
		}
		fill(-1)
		allocs := testing.AllocsPerRun(1000, func() {
			if !g.TryOpenBorrowedBatch(&b) {
				panic("no batch")
			}
			for i := 0; i < b.Count; i++ {
				p := &b.Packets[i]
				if p.Err != nil || !p.Ready {
					panic("decrypt failure")
				}
				p.Lease.Release()
				p.Ready, p.Plaintext = false, nil
			}
		})
		if allocs != 0 {
			t.Fatalf("allocations/batch=%g", allocs)
		}
		b.Reset()
		var offsets []uint32
		for {
			off, _, ok := g.dev.TryAcquireSlot()
			if !ok {
				break
			}
			offsets = append(offsets, off)
		}
		fill(-1)
		if g.TryOpenBorrowedBatch(&b) {
			t.Fatal("submitted without slots")
		}
		g.dev.ReleaseSlot(offsets[len(offsets)-1])
		offsets = offsets[:len(offsets)-1]
		if g.TryOpenBorrowedBatch(&b) {
			t.Fatal("submitted a one-packet batch")
		}
		for _, off := range offsets {
			g.dev.ReleaseSlot(off)
		}
		if !g.TryOpenBorrowedBatch(&b) {
			t.Fatal("slots not recovered")
		}
		if err := g.Close(); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < b.Count; i++ {
			if !bytes.Equal(b.Packets[i].Plaintext, plain) {
				t.Fatal("close invalidated lease")
			}
		}
		b.Reset()
		after := SnapshotTelemetry().Borrow
		if after.Active != before.Active || after.Acquired-before.Acquired != after.Released-before.Released {
			t.Fatalf("lease leak: before=%+v after=%+v", before, after)
		}
		t.Logf("AES-%d: badtag isolation, exhaustion, close, zero allocations verified", keySize*8)
	}
}
