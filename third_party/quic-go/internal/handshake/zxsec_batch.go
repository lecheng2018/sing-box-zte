package handshake

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"

	"github.com/sagernet/quic-go/internal/protocol"
	"zte/zx279133sec"
)

type ReceiveBatch struct {
	Data         zx279133sec.BorrowedBatch
	PacketNumber [zx279133sec.MaxBorrowedBatch]protocol.PacketNumber
	KeyPhase     [zx279133sec.MaxBorrowedBatch]protocol.KeyPhaseBit
	aead         cipher.AEAD
}

func (b *ReceiveBatch) Reset() {
	b.Data.Reset()
	b.aead = nil
}

func (a *updatableAEAD) PrepareReceiveBatch(b *ReceiveBatch) bool {
	if a.prepared != nil || !a.handshakeConfirmed || b.Data.Count < 2 || b.Data.Count > zx279133sec.MaxBorrowedBatch {
		return false
	}
	wrapped, ok := a.rcvAEAD.(*xorNonceAEAD)
	if !ok {
		return false
	}
	batcher, ok := wrapped.aead.(zx279133sec.BatchBorrowingAEAD)
	if !ok {
		return false
	}
	for i := 0; i < b.Data.Count; i++ {
		if b.KeyPhase[i] != a.keyPhase.Bit() {
			return false
		}
		p := &b.Data.Packets[i]
		p.Nonce = wrapped.nonceMask
		var pn [8]byte
		binary.BigEndian.PutUint64(pn[:], uint64(b.PacketNumber[i]))
		for j := range pn {
			p.Nonce[4+j] ^= pn[j]
		}
	}
	if !batcher.TryOpenBorrowedBatch(&b.Data) {
		return false
	}
	b.aead = a.rcvAEAD
	a.prepared = b
	return true
}

func (a *updatableAEAD) FinishReceiveBatch(b *ReceiveBatch) {
	if a.prepared == b {
		a.prepared = nil
	}
}

func (a *updatableAEAD) openAEAD(aead cipher.AEAD, dst, src, ad []byte, lease *zx279133sec.PlaintextLease) ([]byte, error) {
	if b := a.prepared; b != nil && b.aead == aead && len(src) > 0 {
		pn := protocol.PacketNumber(binary.BigEndian.Uint64(a.nonceBuf[len(a.nonceBuf)-8:]))
		for i := 0; i < b.Data.Count; i++ {
			p := &b.Data.Packets[i]
			if p.Ready && b.PacketNumber[i] == pn && len(p.Ciphertext) == len(src) &&
				&p.Ciphertext[0] == &src[0] && bytes.Equal(p.AAD, ad) {
				p.Ready = false
				quicSECStats.batchConsumed.Add(1)
				if p.Err == nil {
					quicSECStats.opened.Add(1)
					quicSECStats.openBytes.Add(uint64(len(p.Plaintext)))
				}
				return p.Plaintext, p.Err
			}
		}
	}
	return openDataAEAD(aead, dst, a.nonceBuf, src, ad, lease)
}
