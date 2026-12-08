package handshake

import (
	"bytes"
	"crypto/cipher"
	"crypto/tls"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
	"zte/zx279133sec"
)

type closeProbe struct {
	cipher.AEAD
	closed bool
	closes int
}

func (a *closeProbe) Close() error {
	if !a.closed {
		a.closed = true
		a.closes++
	}
	return nil
}

func TestSECKeyLifecycle(t *testing.T) {
	var probes []*closeProbe
	old := zx279133sec.NewAESGCMHook
	defer func() { zx279133sec.NewAESGCMHook = old }()
	zx279133sec.NewAESGCMHook = func(key []byte) (cipher.AEAD, error) {
		a := aeadAESGCMTLS13(key, make([]byte, 12)).(*xorNonceAEAD).aead
		probe := &closeProbe{AEAD: a}
		probes = append(probes, probe)
		return probe, nil
	}
	before := quicSECStats.active.Load()
	a := newUpdatableAEAD(&utils.RTTStats{}, nil, utils.DefaultLogger, protocol.Version1)
	suite := getCipherSuite(tls.TLS_AES_128_GCM_SHA256)
	secret := bytes.Repeat([]byte{1}, 32)
	a.SetReadKey(suite, secret)
	a.SetWriteKey(suite, secret)
	if len(probes) != 4 {
		t.Fatalf("initial AEADs: %d", len(probes))
	}
	for range 20 {
		a.rollKeys()
		live := 0
		for _, p := range probes {
			if !p.closed {
				live++
			}
		}
		if live != 5 {
			t.Fatalf("live AEADs after update: %d", live)
		}
	}
	a.prevRcvAEADExpiry = monotime.Now().Add(-time.Second)
	_, _ = a.Open(nil, make([]byte, 16), monotime.Now(), 100, a.keyPhase.Bit(), nil)
	if a.prevRcvAEAD != nil {
		t.Fatal("expired key retained")
	}
	a.SetReadKey(suite, secret)
	a.SetWriteKey(suite, secret)
	active := quicSECStats.active.Load()
	zx279133sec.QUICResetTelemetryHook()
	if quicSECStats.active.Load() != active || quicSECStats.allocated.Load() != 0 || quicSECStats.updates.Load() != 0 {
		t.Fatal("counter reset changed active sessions or retained cumulative counters")
	}
	a.close()
	a.close()
	for i, p := range probes {
		if p.closes != 1 {
			t.Fatalf("AEAD %d closed %d times", i, p.closes)
		}
	}
	if got := quicSECStats.active.Load(); got != before {
		t.Fatalf("active: %d -> %d", before, got)
	}
}

func TestSECMatchesSoftware(t *testing.T) {
	for _, version := range []protocol.Version{protocol.Version1, protocol.Version2} {
		for _, id := range []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256} {
			suite := getCipherSuite(id)
			secret := bytes.Repeat([]byte{3}, suite.Hash.Size())
			accelerated := createDataAEAD(suite, secret, version)
			reference := createAEAD(suite, secret, version)
			for _, size := range []int{0, 64, 511, 512, 1200, 1350} {
				for _, inPlace := range []bool{false, true} {
					nonce := []byte{0, 0, 0, 0, byte(version), byte(id), byte(size >> 8), byte(size)}
					plain := bytes.Repeat([]byte{7}, size)
					aad := []byte("quic-header-associated-data")
					expected := reference.Seal(nil, nonce, plain, aad)
					input := append(make([]byte, 0, size+16), plain...)
					var dst []byte
					if inPlace {
						dst = input[:0]
					}
					ciphertext := accelerated.Seal(dst, nonce, input, aad)
					if !bytes.Equal(expected, ciphertext) {
						t.Fatalf("Seal mismatch v=%d suite=%x size=%d", version, id, size)
					}
					if inPlace {
						dst = ciphertext[:0]
					} else {
						dst = nil
					}
					decoded, err := accelerated.Open(dst, nonce, ciphertext, aad)
					if err != nil || !bytes.Equal(decoded, plain) {
						t.Fatalf("Open: %v", err)
					}
					bad := append([]byte(nil), expected...)
					bad[len(bad)-1] ^= 1
					if _, err := accelerated.Open(nil, nonce, bad, aad); err == nil {
						t.Fatal("accepted tampered tag")
					}
				}
			}
			closeDataAEAD(accelerated)
		}
	}
}

func TestSECSoftwareOverride(t *testing.T) {
	t.Setenv("ZXSEC_QUIC_SOFTWARE", "1")
	old := zx279133sec.NewAESGCMHook
	defer func() { zx279133sec.NewAESGCMHook = old }()
	zx279133sec.NewAESGCMHook = func([]byte) (cipher.AEAD, error) { t.Fatal("SEC called despite override"); return nil, nil }
	a := createDataAEAD(getCipherSuite(tls.TLS_AES_128_GCM_SHA256), make([]byte, 32), protocol.Version1)
	closeDataAEAD(a)
}
