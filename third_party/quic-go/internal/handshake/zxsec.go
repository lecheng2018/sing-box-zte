package handshake

import (
	"crypto/cipher"
	"crypto/fips140"
	"crypto/tls"
	"io"
	"os"
	"sync/atomic"

	"github.com/sagernet/quic-go/internal/protocol"
	"zte/zx279133sec"
)

var quicSECStats struct {
	aes128        atomic.Uint64
	aes256        atomic.Uint64
	chacha        atomic.Uint64
	allocated     atomic.Uint64
	released      atomic.Uint64
	active        atomic.Int64
	updates       atomic.Uint64
	sealed        atomic.Uint64
	opened        atomic.Uint64
	sealBytes     atomic.Uint64
	openBytes     atomic.Uint64
	batchPrepared atomic.Uint64
	batchConsumed atomic.Uint64
	borrowStreams atomic.Uint64
}

func init() {
	zx279133sec.QUICResetTelemetryHook = func() {
		for _, counter := range []*atomic.Uint64{
			&quicSECStats.aes128, &quicSECStats.aes256, &quicSECStats.chacha,
			&quicSECStats.allocated, &quicSECStats.released, &quicSECStats.updates,
			&quicSECStats.sealed, &quicSECStats.opened,
			&quicSECStats.sealBytes, &quicSECStats.openBytes,
			&quicSECStats.batchPrepared, &quicSECStats.batchConsumed, &quicSECStats.borrowStreams,
		} {
			counter.Store(0)
		}
	}
	zx279133sec.QUICTelemetryHook = func() any {
		return map[string]any{
			"aes128_key_directions":      quicSECStats.aes128.Load(),
			"aes256_key_directions":      quicSECStats.aes256.Load(),
			"chacha_key_directions":      quicSECStats.chacha.Load(),
			"active_hw_aeads":            quicSECStats.active.Load(),
			"allocated_hw_aeads":         quicSECStats.allocated.Load(),
			"released_hw_aeads":          quicSECStats.released.Load(),
			"key_updates":                quicSECStats.updates.Load(),
			"sec_aead_seal_packets":      quicSECStats.sealed.Load(),
			"sec_aead_open_packets":      quicSECStats.opened.Load(),
			"sec_aead_seal_bytes":        quicSECStats.sealBytes.Load(),
			"sec_aead_open_bytes":        quicSECStats.openBytes.Load(),
			"sec_batch_prepared_packets": quicSECStats.batchPrepared.Load(),
			"sec_batch_consumed_packets": quicSECStats.batchConsumed.Load(),
			"sec_tx_arena":               zx279133sec.SealArenaTelemetry(),
			"stream_borrow_readers":      quicSECStats.borrowStreams.Load(),
		}
	}
}

func recordQUICSuite(id uint16) {
	switch id {
	case tls.TLS_AES_128_GCM_SHA256:
		quicSECStats.aes128.Add(1)
	case tls.TLS_AES_256_GCM_SHA384:
		quicSECStats.aes256.Add(1)
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		quicSECStats.chacha.Add(1)
	}
}

func createDataAEAD(suite cipherSuite, secret []byte, version protocol.Version) cipher.AEAD {
	if fips140.Enabled() || os.Getenv("ZXSEC_QUIC_SOFTWARE") == "1" ||
		(suite.ID != tls.TLS_AES_128_GCM_SHA256 && suite.ID != tls.TLS_AES_256_GCM_SHA384) {
		return createAEAD(suite, secret, version)
	}
	keyLabel, ivLabel := hkdfLabelKeyV1, hkdfLabelIVV1
	if version == protocol.Version2 {
		keyLabel, ivLabel = hkdfLabelKeyV2, hkdfLabelIVV2
	}
	key := hkdfExpandLabel(suite.Hash, secret, nil, keyLabel, suite.KeyLen)
	iv := hkdfExpandLabel(suite.Hash, secret, nil, ivLabel, suite.IVLen())
	aead, err := zx279133sec.FastNewAESGCM(key)
	if err != nil {
		return createAEAD(suite, secret, version)
	}
	if _, ok := aead.(io.Closer); ok {
		quicSECStats.allocated.Add(1)
		quicSECStats.active.Add(1)
		aead = &quicSECAEAD{AEAD: aead}
	}
	wrapped := &xorNonceAEAD{aead: aead}
	copy(wrapped.nonceMask[:], iv)
	return wrapped
}

type quicSECAEAD struct {
	cipher.AEAD
	closed bool
}

func (a *quicSECAEAD) Seal(dst, nonce, plain, aad []byte) []byte {
	out := a.AEAD.Seal(dst, nonce, plain, aad)
	quicSECStats.sealed.Add(1)
	quicSECStats.sealBytes.Add(uint64(len(plain)))
	return out
}

func (a *quicSECAEAD) Open(dst, nonce, ciphertext, aad []byte) ([]byte, error) {
	out, err := a.AEAD.Open(dst, nonce, ciphertext, aad)
	if err == nil {
		quicSECStats.opened.Add(1)
		quicSECStats.openBytes.Add(uint64(len(ciphertext) - a.Overhead()))
	}
	return out, err
}

func (a *quicSECAEAD) TryOpenBorrowedBatch(b *zx279133sec.BorrowedBatch) bool {
	batcher, ok := a.AEAD.(zx279133sec.BatchBorrowingAEAD)
	if !ok || !batcher.TryOpenBorrowedBatch(b) {
		return false
	}
	for i := 0; i < b.Count; i++ {
		p := &b.Packets[i]
		if p.Ready {
			quicSECStats.batchPrepared.Add(1)
		}
	}
	return true
}

func (a *quicSECAEAD) OpenBorrowed(dst, nonce, ciphertext, aad []byte, lease *zx279133sec.PlaintextLease) ([]byte, error) {
	borrower, ok := a.AEAD.(zx279133sec.BorrowingAEAD)
	if !ok {
		return a.Open(dst, nonce, ciphertext, aad)
	}
	out, err := borrower.OpenBorrowed(dst, nonce, ciphertext, aad, lease)
	if err == nil {
		quicSECStats.opened.Add(1)
		quicSECStats.openBytes.Add(uint64(len(ciphertext) - a.Overhead()))
	}
	return out, err
}

func (a *quicSECAEAD) Close() error {
	if !a.closed {
		a.closed = true
		zx279133sec.CloseAEAD(a.AEAD)
		quicSECStats.released.Add(1)
		quicSECStats.active.Add(-1)
	}
	return nil
}

func closeDataAEAD(a cipher.AEAD) {
	if wrapped, ok := a.(*xorNonceAEAD); ok {
		zx279133sec.CloseAEAD(wrapped.aead)
	}
}

func (a *updatableAEAD) close() {
	for _, old := range []cipher.AEAD{a.prevRcvAEAD, a.rcvAEAD, a.sendAEAD, a.nextRcvAEAD, a.nextSendAEAD} {
		closeDataAEAD(old)
	}
}

func RecordStreamBorrowReader() {
	quicSECStats.borrowStreams.Add(1)
}
