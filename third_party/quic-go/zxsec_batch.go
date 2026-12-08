package quic

import (
	"github.com/sagernet/quic-go/internal/handshake"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
	"zte/zx279133sec"
)

type receiveBatch struct {
	packets [zx279133sec.MaxBorrowedBatch]receivedPacket
	crypto  handshake.ReceiveBatch
	headers [zx279133sec.MaxBorrowedBatch][128]byte
	opener  receiveBatchOpener
}

type receiveBatchOpener interface {
	PrepareReceiveBatch(*handshake.ReceiveBatch) bool
	FinishReceiveBatch(*handshake.ReceiveBatch)
}

func (b *receiveBatch) reset() {
	if b.opener != nil {
		b.opener.FinishReceiveBatch(&b.crypto)
		b.opener = nil
	}
	b.crypto.Reset()
	clear(b.packets[:])
}

func (u *packetUnpacker) prepareBatch(b *receiveBatch, count int) {
	if count < 2 || count > len(b.packets) {
		return
	}
	opener, err := u.cs.Get1RTTOpener()
	if err != nil {
		return
	}
	batcher, ok := opener.(receiveBatchOpener)
	if !ok {
		return
	}
	var highest protocol.PacketNumber
	for i := 0; i < count; i++ {
		p := &b.packets[i]
		hdrLen := 1 + u.shortHdrConnIDLen
		if len(p.data) < hdrLen+20 || wire.IsLongHeaderPacket(p.data[0]) {
			break
		}
		first := p.data[0]
		var pnBytes [4]byte
		copy(pnBytes[:], p.data[hdrLen:hdrLen+4])
		l, pn, pnLen, kp, parseErr := u.unpackShortHeader(opener, p.data)
		if l <= len(b.headers[i]) {
			copy(b.headers[i][:], p.data[:l])
		}
		p.data[0] = first
		copy(p.data[hdrLen:hdrLen+4], pnBytes[:])
		if l > len(b.headers[i]) || (parseErr != nil && parseErr != wire.ErrInvalidReservedBits) {
			break
		}
		pn = opener.DecodePacketNumber(pn, pnLen)
		if i > 0 {
			pn = protocol.DecodePacketNumber(pnLen, highest, pn&((1<<(8*pnLen))-1))
		}
		highest = max(highest, pn)
		b.crypto.PacketNumber[i], b.crypto.KeyPhase[i] = pn, kp
		entry := &b.crypto.Data.Packets[i]
		entry.Ciphertext, entry.AAD = p.data[l:], b.headers[i][:l]
		b.crypto.Data.Count++
	}
	if b.crypto.Data.Count >= 2 && batcher.PrepareReceiveBatch(&b.crypto) {
		b.opener = batcher
	}
}

func (c *Conn) handleBatchedPackets(u *packetUnpacker) (wasProcessed bool, _ error) {
	b := &c.receiveBatch
	defer b.reset()
	for handled := 0; handled < maxPacketsToProcess; {
		b.reset()
		c.receivedPacketMx.Lock()
		n := min(zx279133sec.MaxBorrowedBatch, c.receivedPackets.Len(), maxPacketsToProcess-handled)
		for i := 0; i < n; i++ {
			b.packets[i] = c.receivedPackets.PopFront()
		}
		c.receivedPacketMx.Unlock()
		if n == 0 {
			break
		}
		u.prepareBatch(b, n)
		for i := 0; i < n; i++ {
			processed, err := c.handleOnePacket(b.packets[i], 0)
			if err != nil {
				b.packets[i].buffer.MaybeRelease()
				for j := i + 1; j < n; j++ {
					b.packets[j].buffer.Decrement()
					b.packets[j].buffer.MaybeRelease()
				}
				return false, err
			}
			wasProcessed = wasProcessed || processed
		}
		handled += n
	}
	c.receivedPacketMx.Lock()
	hasMore := !c.receivedPackets.Empty()
	c.receivedPacketMx.Unlock()
	if hasMore {
		select {
		case c.notifyReceivedPacket <- struct{}{}:
		default:
		}
	}
	return wasProcessed, nil
}
