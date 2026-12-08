package quic

import (
	"os"
	"sync"

	"github.com/sagernet/quic-go/internal/ackhandler"
	"github.com/sagernet/quic-go/internal/handshake"
	"github.com/sagernet/quic-go/internal/monotime"
	"zte/zx279133sec"
)

var txArenaEnabled = os.Getenv("ZXSEC_QUIC_TX_ARENA") == "1"
var arenaBufferPool = sync.Pool{New: func() any { return new(packetBuffer) }}

type arenaPacket struct {
	start     int
	end       int
	headerLen int
	pnLen     int
}

func (p *packetPacker) acquireSealArena() *packetBuffer {
	sealer, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return nil
	}
	arenaSealer, ok := sealer.(handshake.ArenaShortHeaderSealer)
	if !ok {
		return nil
	}
	b := arenaBufferPool.Get().(*packetBuffer)
	if !arenaSealer.BeginSealArena(&b.arena) {
		arenaBufferPool.Put(b)
		return nil
	}
	b.refCount = 1
	b.Data = b.arena.Bytes()[:0]
	b.arenaSealer = arenaSealer
	return b
}

func (b *packetBuffer) finishSealArena() error {
	if err := b.arenaSealer.EndSealArena(&b.arena); err != nil {
		return err
	}
	for i := 0; i < b.arenaCount; i++ {
		p := &b.arenaPackets[i]
		raw := b.Data[p.start:p.end]
		pnOffset := p.headerLen - p.pnLen
		b.arenaSealer.EncryptHeader(raw[pnOffset+4:pnOffset+20], &raw[0], raw[pnOffset:p.headerLen])
	}
	b.arenaSealer = nil
	return nil
}

func (c *Conn) sendPacketsArena(now monotime.Time) (bool, error) {
	p, ok := c.packer.(*packetPacker)
	if !ok {
		return false, nil
	}
	buf := p.acquireSealArena()
	if buf == nil {
		return false, nil
	}
	maxSize := c.maxPacketSize()
	if maxSize*zx279133sec.MaxSealArenaBatch > buf.Cap() {
		buf.Release()
		return false, nil
	}
	ecn := c.sentPacketHandler.ECNMode(true)
	gso := c.conn.capabilities().GSO
	stop := false
	for {
		size, err := c.appendOneShortHeaderPacket(buf, maxSize, ecn, now)
		if err != nil {
			if err != errNothingToPack {
				buf.Release()
				return true, err
			}
			if buf.Len() == 0 {
				buf.Release()
				return true, nil
			}
			stop = true
		}
		if !stop {
			mode := c.sentPacketHandler.SendMode(now)
			if mode == ackhandler.SendPacingLimited {
				c.resetPacingDeadline()
			}
			stop = mode != ackhandler.SendAny
		}
		c.receivedPacketMx.Lock()
		hasPackets := !c.receivedPackets.Empty()
		c.receivedPacketMx.Unlock()
		if hasPackets {
			c.pacingDeadline = deadlineSendImmediately
			stop = true
		}
		if stop || buf.arenaCount == zx279133sec.MaxSealArenaBatch ||
			(gso && size != maxSize) || c.sentPacketHandler.ECNMode(true) != ecn {
			break
		}
	}
	if err := buf.finishSealArena(); err != nil {
		buf.Release()
		return true, err
	}
	var gsoSize uint16
	if gso {
		gsoSize = uint16(maxSize)
	}
	c.sendQueue.Send(buf, gsoSize, ecn)
	if !stop && !c.sendQueue.WouldBlock() {
		c.pacingDeadline = deadlineSendImmediately
	}
	return true, nil
}
