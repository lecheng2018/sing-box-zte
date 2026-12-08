//go:build linux

package zx279133sec

func (g *hwGCM) TryAcquireSealArena(b *SealArena) bool {
	if b == nil || b.Active() || g.closed.Load() {
		return false
	}
	off, buffer, ok := g.dev.TryAcquireSlot()
	if !ok {
		return false
	}
	b.dev, b.offset, b.buffer = g.dev, off, buffer
	sealArenaStats.acquired.Add(1)
	sealArenaStats.active.Add(1)
	return true
}

func (g *hwGCM) QueueSealArena(b *SealArena, start, headerLen, plainLen int, nonce []byte) error {
	if b == nil || b.dev != g.dev || g.closed.Load() || b.failed != nil ||
		len(nonce) != gcmStandardNonceSz || start < 0 || headerLen < 0 || headerLen > maxInlineAAD ||
		plainLen < 0 || plainLen > MaxDataLen || headerLen+plainLen+gcmTagSize > MaxDataLen ||
		start > len(b.buffer)-headerLen-plainLen-gcmTagSize || b.count == MaxSealArenaBatch {
		return ErrInvalidArg
	}
	end := start + headerLen + plainLen + gcmTagSize
	b.used = max(b.used, end)
	data := start + headerLen
	if plainLen < g.minHWBytes {
		g.sw.Seal(b.buffer[data:data], nonce, b.buffer[data:data+plainLen], b.buffer[start:data])
		sdkStats.aesGCM.tx.recordSW(plainLen, FallbackShortPayload)
		return nil
	}
	op := &b.ops[b.count]
	*op = Op{SessID: g.sessID, Dir: DirEncrypt, TagLen: gcmTagSize,
		AADLen: uint16(headerLen), AADOff: b.offset + uint32(start),
		DataOff: b.offset + uint32(data), PayloadLen: uint32(plainLen), Status: -1}
	copy(op.IV[:], nonce)
	b.count++
	return nil
}
