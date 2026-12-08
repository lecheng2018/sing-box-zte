//go:build linux

package zx279133sec

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
)

func TestBorrowedGCMHardware(t *testing.T) {
	for _, keySize := range []int{16, 24, 32} {
		key := bytes.Repeat([]byte{byte(keySize)}, keySize)
		a, err := NewAESGCM(key)
		if err != nil {
			t.Fatal(err)
		}
		g, ok := a.(*hwGCM)
		if !ok {
			if os.Getenv("ZXSEC_REQUIRE_HW") == "1" {
				t.Fatalf("AES-%d hardware unavailable", keySize*8)
			}
			t.Skip("SEC device unavailable")
		}
		t.Cleanup(func() { g.Close() })
		before := SnapshotTelemetry()
		var lease PlaintextLease
		var nonce [12]byte
		aad := []byte("authenticated-quic-short-header")
		for i, size := range []int{0, 64, 511, 512, 1200, 1350, 16384} {
			binary.BigEndian.PutUint64(nonce[4:], uint64(i))
			plain := bytes.Repeat([]byte{byte(i)}, size)
			ct := g.sw.Seal(nil, nonce[:], plain, aad)
			got, err := g.OpenBorrowed(make([]byte, 0, len(ct)), nonce[:], ct, aad, &lease)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("AES-%d size=%d: %v", keySize*8, size, err)
			}
			if size >= g.minHWBytes && !lease.Active() {
				t.Fatalf("hardware borrow not used: size=%d", size)
			}
			lease.Release()
			lease.Release()
			ct[len(ct)-1] ^= 1
			got, err = g.OpenBorrowed(nil, nonce[:], ct, aad, &lease)
			if err == nil || got != nil || lease.Active() {
				t.Fatal("bad tag delivered plaintext or retained a lease")
			}
		}
		plain := bytes.Repeat([]byte{7}, 1200)
		ct := g.sw.Seal(nil, nonce[:], plain, aad)
		leases := make([]PlaintextLease, len(g.dev.slotUsed))
		for i := range leases {
			got, err := g.OpenBorrowed(nil, nonce[:], ct, aad, &leases[i])
			if err != nil || !bytes.Equal(got, plain) || !leases[i].Active() {
				t.Fatalf("acquiring slot %d: %v", i, err)
			}
		}
		got, err := g.OpenBorrowed(nil, nonce[:], ct, aad, &lease)
		if err != nil || !bytes.Equal(got, plain) || lease.Active() {
			t.Fatal("slot exhaustion fallback failed")
		}
		for i := range leases {
			leases[i].Release()
		}
		dst := make([]byte, 0, len(ct))
		copied := testing.AllocsPerRun(1000, func() {
			if _, err := g.Open(dst, nonce[:], ct, aad); err != nil {
				panic(err)
			}
		})
		borrowed := testing.AllocsPerRun(1000, func() {
			if _, err := g.OpenBorrowed(dst, nonce[:], ct, aad, &lease); err != nil {
				panic(err)
			}
			lease.Release()
		})
		if borrowed > copied {
			t.Fatalf("allocations/packet: borrowed=%g copied=%g", borrowed, copied)
		}
		got, err = g.OpenBorrowed(nil, nonce[:], ct, aad, &lease)
		if err != nil || !lease.Active() {
			t.Fatal("final borrow failed")
		}
		if err := g.Close(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatal("closing session invalidated borrowed plaintext")
		}
		lease.Release()
		after := SnapshotTelemetry()
		b, e := before.Borrow, after.Borrow
		if e.Active != b.Active || e.Acquired-b.Acquired != e.Released-b.Released {
			t.Fatalf("lease leak: before=%+v after=%+v", b, e)
		}
		if after.AESGCM.RX.SWFallbackIOCTLErr != before.AESGCM.RX.SWFallbackIOCTLErr {
			t.Fatal("hardware ioctl error")
		}
		t.Logf("AES-%d verified; slots=%d borrowed=%d active=%d allocations/packet borrow=%g copy=%g", keySize*8, len(leases), e.Acquired-b.Acquired, e.Active, borrowed, copied)
	}
}
