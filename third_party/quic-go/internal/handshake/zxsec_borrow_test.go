package handshake

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"crypto/tls"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/qerr"
	"github.com/sagernet/quic-go/internal/utils"
	"zte/zx279133sec"
)

func TestSECUpdatableBorrowed(t *testing.T) {
	for _, version := range []protocol.Version{protocol.Version1, protocol.Version2} {
		for _, id := range []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256} {
			suite := getCipherSuite(id)
			secret := bytes.Repeat([]byte{3}, suite.Hash.Size())
			a := newUpdatableAEAD(&utils.RTTStats{}, nil, utils.DefaultLogger, version)
			a.SetReadKey(suite, secret)
			a.SetWriteKey(suite, secret)
			before := zx279133sec.SnapshotTelemetry().Borrow
			var lease zx279133sec.PlaintextLease
			plain := bytes.Repeat([]byte{7}, 1200)
			ad := []byte("short-header")
			now := monotime.Now()
			seal := func(pn protocol.PacketNumber, secret []byte) []byte {
				var nonce [8]byte
				binary.BigEndian.PutUint64(nonce[:], uint64(pn))
				return createAEAD(suite, secret, version).Seal(nil, nonce[:], plain, ad)
			}
			open := func(pn protocol.PacketNumber, kp protocol.KeyPhaseBit, ct []byte) {
				t.Helper()
				got, err := a.OpenBorrowed(make([]byte, 0, len(ct)), ct, now, pn, kp, ad, &lease)
				if err != nil || !bytes.Equal(got, plain) {
					t.Fatalf("v=%d suite=%x pn=%d: %v", version, id, pn, err)
				}
				lease.Release()
			}
			for _, pn := range []protocol.PacketNumber{10, 8, 10} {
				open(pn, protocol.KeyPhaseZero, seal(pn, secret))
			}
			ct := seal(11, secret)
			dst := make([]byte, 0, len(ct))
			copied := testing.AllocsPerRun(1000, func() {
				if _, err := a.Open(dst, ct, now, 11, protocol.KeyPhaseZero, ad); err != nil {
					panic(err)
				}
			})
			borrowed := testing.AllocsPerRun(1000, func() {
				if _, err := a.OpenBorrowed(dst, ct, now, 11, protocol.KeyPhaseZero, ad, &lease); err != nil {
					panic(err)
				}
				lease.Release()
			})
			if borrowed > copied {
				t.Fatalf("allocations/packet borrowed=%g copied=%g", borrowed, copied)
			}
			ct[len(ct)-1] ^= 1
			got, err := a.OpenBorrowed(dst, ct, now, 11, protocol.KeyPhaseZero, ad, &lease)
			if !errors.Is(err, ErrDecryptionFailed) || got != nil || lease.Active() {
				t.Fatal("bad tag delivered plaintext")
			}
			next := append([]byte(nil), a.nextRcvTrafficSecret...)
			open(20, protocol.KeyPhaseOne, seal(20, next))
			open(9, protocol.KeyPhaseZero, seal(9, secret))
			open(21, protocol.KeyPhaseOne, seal(21, next))
			got, err = a.OpenBorrowed(dst, seal(30, a.nextRcvTrafficSecret), now, 30, protocol.KeyPhaseZero, ad, &lease)
			var transportErr *qerr.TransportError
			if !errors.As(err, &transportErr) || transportErr.ErrorCode != qerr.KeyUpdateError || got != nil || lease.Active() {
				t.Fatalf("too-fast update leaked plaintext/lease: %v", err)
			}
			a.prevRcvAEADExpiry = now.Add(-1)
			got, err = a.OpenBorrowed(dst, seal(9, secret), now, 9, protocol.KeyPhaseZero, ad, &lease)
			if !errors.Is(err, ErrKeysDropped) || got != nil || lease.Active() {
				t.Fatalf("expired key: %v", err)
			}
			a.close()
			after := zx279133sec.SnapshotTelemetry().Borrow
			if after.Active != before.Active || after.Acquired-before.Acquired != after.Released-before.Released {
				t.Fatalf("lease leak: before=%+v after=%+v", before, after)
			}
			if os.Getenv("ZXSEC_REQUIRE_HW") == "1" && id != tls.TLS_CHACHA20_POLY1305_SHA256 && after.Acquired == before.Acquired {
				t.Fatal("hardware borrow not exercised")
			}
			t.Logf("v=%d suite=%x borrowed=%d active=%d allocations/packet borrowed=%g copied=%g", version, id, after.Acquired-before.Acquired, after.Active, borrowed, copied)
		}
	}
}
