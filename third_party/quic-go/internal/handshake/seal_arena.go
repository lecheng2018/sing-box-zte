package handshake

import (
	"encoding/binary"

	"github.com/sagernet/quic-go/internal/protocol"
	"zte/zx279133sec"
)

type ArenaShortHeaderSealer interface {
	ShortHeaderSealer
	BeginSealArena(*zx279133sec.SealArena) bool
	QueueSealArena(*zx279133sec.SealArena, int, int, int, protocol.PacketNumber) error
	EndSealArena(*zx279133sec.SealArena) error
	AbortSealArena(*zx279133sec.SealArena)
}

func (a *updatableAEAD) arenaAEAD() (zx279133sec.ArenaSealingAEAD, *xorNonceAEAD) {
	wrapped, ok := a.sendAEAD.(*xorNonceAEAD)
	if !ok {
		return nil, nil
	}
	tracked, ok := wrapped.aead.(*quicSECAEAD)
	if !ok {
		return nil, nil
	}
	arena, _ := tracked.AEAD.(zx279133sec.ArenaSealingAEAD)
	return arena, wrapped
}

func (a *updatableAEAD) BeginSealArena(b *zx279133sec.SealArena) bool {
	if a.txArena != nil {
		return false
	}
	a.KeyPhase()
	arena, _ := a.arenaAEAD()
	if arena == nil || !arena.TryAcquireSealArena(b) {
		return false
	}
	a.txArena = b
	return true
}

func (a *updatableAEAD) QueueSealArena(b *zx279133sec.SealArena, start, headerLen, plainLen int, pn protocol.PacketNumber) error {
	if a.txArena != b {
		return zx279133sec.ErrInvalidArg
	}
	arena, wrapped := a.arenaAEAD()
	if arena == nil {
		return zx279133sec.ErrUnavailable
	}
	nonce := wrapped.nonceMask
	var sequence [8]byte
	binary.BigEndian.PutUint64(sequence[:], uint64(pn))
	for i, v := range sequence {
		nonce[4+i] ^= v
	}
	if err := arena.QueueSealArena(b, start, headerLen, plainLen, nonce[:]); err != nil {
		return err
	}
	a.recordSealedPacket(pn)
	quicSECStats.sealed.Add(1)
	quicSECStats.sealBytes.Add(uint64(plainLen))
	return nil
}

func (a *updatableAEAD) EndSealArena(b *zx279133sec.SealArena) error {
	if a.txArena != b {
		return zx279133sec.ErrInvalidArg
	}
	a.txArena = nil
	return b.Submit()
}

func (a *updatableAEAD) AbortSealArena(b *zx279133sec.SealArena) {
	if a.txArena == b {
		a.txArena = nil
	}
}
