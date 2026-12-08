package handshake

import (
	"bytes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/qerr"
	"github.com/sagernet/quic-go/internal/utils"
	"zte/zx279133sec"
)

type softwareBatchProbe struct {
	cipher.AEAD
}

func (p *softwareBatchProbe) Close() error { return nil }
func (p *softwareBatchProbe) TryOpenBorrowedBatch(b *zx279133sec.BorrowedBatch) bool {
	for i := 0; i < b.Count; i++ {
		e := &b.Packets[i]
		e.Plaintext, e.Err = p.Open(nil, e.Nonce[:], e.Ciphertext, e.AAD)
		e.Ready = true
	}
	return true
}

func TestSECReceiveBatchState(t *testing.T) {
	for _, hardware := range []bool{false, true} {
		name := "software-model"
		if hardware {
			name = "hardware"
		}
		t.Run(name, func(t *testing.T) {
			old := zx279133sec.NewAESGCMHook
			defer func() { zx279133sec.NewAESGCMHook = old }()
			if !hardware {
				zx279133sec.NewAESGCMHook = func(key []byte) (cipher.AEAD, error) {
					return &softwareBatchProbe{AEAD: aeadAESGCMTLS13(key, make([]byte, 12)).(*xorNonceAEAD).aead}, nil
				}
			}
			suite := getCipherSuite(tls.TLS_AES_128_GCM_SHA256)
			secret := bytes.Repeat([]byte{5}, 32)
			a := newUpdatableAEAD(&utils.RTTStats{}, nil, utils.DefaultLogger, protocol.Version1)
			a.SetReadKey(suite, secret)
			a.SetWriteKey(suite, secret)
			a.SetHandshakeConfirmed()
			defer a.close()
			before := zx279133sec.SnapshotTelemetry().Borrow
			plain, ad := bytes.Repeat([]byte{9}, 1350), []byte("authenticated-short-header")
			var b ReceiveBatch
			defer b.Reset()
			fill := func(numbers []protocol.PacketNumber, phase protocol.KeyPhaseBit, secret []byte, bad int) {
				a.FinishReceiveBatch(&b)
				b.Reset()
				b.Data.Count = len(numbers)
				sw := createAEAD(suite, secret, protocol.Version1)
				for i, pn := range numbers {
					p := &b.Data.Packets[i]
					var nonce [8]byte
					binary.BigEndian.PutUint64(nonce[:], uint64(pn))
					p.Ciphertext, p.AAD = sw.Seal(nil, nonce[:], plain, ad), ad
					if i == bad {
						p.Ciphertext[len(p.Ciphertext)-1] ^= 1
					}
					b.PacketNumber[i], b.KeyPhase[i] = pn, phase
				}
			}
			open := func(i int, good bool) {
				t.Helper()
				p := &b.Data.Packets[i]
				var lease zx279133sec.PlaintextLease
				got, err := a.OpenBorrowed(nil, p.Ciphertext, monotime.Now(), b.PacketNumber[i], b.KeyPhase[i], ad, &lease)
				if good {
					if err != nil || !bytes.Equal(got, plain) {
						t.Fatalf("packet %d: %v", i, err)
					}
				} else if !errors.Is(err, ErrDecryptionFailed) || got != nil || lease.Active() {
					t.Fatalf("bad packet exposed plaintext: %v", err)
				}
				lease.Release()
			}
			fill([]protocol.PacketNumber{10, 8, 10, 11}, protocol.KeyPhaseZero, secret, 1)
			if !a.PrepareReceiveBatch(&b) {
				if hardware && os.Getenv("ZXSEC_REQUIRE_HW") != "1" {
					t.Skip("SEC unavailable")
				}
				t.Fatal("batch path unavailable")
			}
			if a.highestRcvdPN != 0 || a.numRcvdWithCurrentKey != 0 || a.invalidPacketCount != 0 {
				t.Fatal("preparation committed authentication state")
			}
			open(0, true)
			open(1, false)
			open(2, true)
			open(3, true)
			if a.highestRcvdPN != 11 || a.numRcvdWithCurrentKey != 3 || a.invalidPacketCount != 1 {
				t.Fatal("sequential authentication state differs")
			}
			fill([]protocol.PacketNumber{12, 13, 14, 15}, protocol.KeyPhaseZero, secret, -1)
			if !a.PrepareReceiveBatch(&b) {
				t.Fatal("second batch unavailable")
			}
			a.rollKeys()
			for i := 0; i < b.Data.Count; i++ {
				open(i, true)
			}
			fill([]protocol.PacketNumber{16, 17}, protocol.KeyPhaseOne, a.getNextTrafficSecret(suite.Hash, secret), -1)
			if !a.PrepareReceiveBatch(&b) {
				t.Fatal("confirmation batch unavailable")
			}
			open(0, true)
			next := append([]byte(nil), a.nextRcvTrafficSecret...)
			fill([]protocol.PacketNumber{20, 21}, protocol.KeyPhaseZero, next, -1)
			if a.PrepareReceiveBatch(&b) {
				t.Fatal("prepared a different key phase")
			}
			var lease zx279133sec.PlaintextLease
			p := &b.Data.Packets[0]
			got, err := a.OpenBorrowed(nil, p.Ciphertext, monotime.Now(), 20, protocol.KeyPhaseZero, ad, &lease)
			var transportErr *qerr.TransportError
			if !errors.As(err, &transportErr) || transportErr.ErrorCode != qerr.KeyUpdateError || got != nil || lease.Active() {
				t.Fatalf("invalid key update exposed plaintext: %v", err)
			}
			fill([]protocol.PacketNumber{16, 17}, protocol.KeyPhaseOne, a.getNextTrafficSecret(suite.Hash, secret), -1)
			if !a.PrepareReceiveBatch(&b) {
				t.Fatal("close batch unavailable")
			}
			a.close()
			a.FinishReceiveBatch(&b)
			b.Reset()
			after := zx279133sec.SnapshotTelemetry().Borrow
			if after.Active != before.Active || after.Acquired-before.Acquired != after.Released-before.Released {
				t.Fatalf("lease leak: before=%+v after=%+v", before, after)
			}
		})
	}
}
