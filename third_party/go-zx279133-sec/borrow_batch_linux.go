//go:build linux

package zx279133sec

func (g *hwGCM) TryOpenBorrowedBatch(b *BorrowedBatch) bool {
	if b == nil || b.Count < 2 || b.Count > MaxBorrowedBatch || g.closed.Load() {
		return false
	}
	n := 0
	for i := 0; i < b.Count; i++ {
		p := &b.Packets[i]
		if p.Ready || p.Lease.Active() {
			panic("zx279133sec: batch result still in use")
		}
		p.Plaintext, p.Err = nil, nil
		pLen, aLen := len(p.Ciphertext)-gcmTagSize, len(p.AAD)
		if pLen < g.minHWBytes || pLen > MaxDataLen || aLen > maxInlineAAD ||
			uint32(maxInlineAAD+len(p.Ciphertext)) > g.dev.info.SlotSize ||
			aLen+len(p.Ciphertext) > MaxDataLen {
			continue
		}
		off, buf, ok := g.dev.TryAcquireSlot()
		if !ok {
			continue
		}
		copy(buf[:aLen], p.AAD)
		copy(buf[maxInlineAAD:], p.Ciphertext)
		b.ops[n] = Op{SessID: g.sessID, Dir: DirDecrypt, TagLen: gcmTagSize,
			AADLen: uint16(aLen), AADOff: off, DataOff: off + maxInlineAAD,
			PayloadLen: uint32(pLen), Status: -1}
		copy(b.ops[n].IV[:], p.Nonce[:])
		b.offsets[n], b.buffers[n], b.indices[n] = off, buf, i
		n++
	}
	if n < 2 {
		for j := 0; j < n; j++ {
			g.dev.ReleaseSlot(b.offsets[j])
			b.buffers[j] = nil
		}
		return false
	}
	sdkStats.batch.recordSubmit(n)
	_, err := g.dev.SubmitBatch(b.ops[:n])
	for j := 0; j < n; j++ {
		p := &b.Packets[b.indices[j]]
		op := &b.ops[j]
		buf, off := b.buffers[j], b.offsets[j]
		b.buffers[j] = nil
		pLen := int(op.PayloadLen)
		if err != nil || op.Status != 0 {
			clear(buf[maxInlineAAD : maxInlineAAD+pLen])
			g.dev.ReleaseSlot(off)
			if err == nil {
				p.Ready, p.Err = true, ErrAuthFailed
				sdkStats.aesGCM.rx.recordHW(pLen)
			}
			continue
		}
		p.Lease.dev, p.Lease.offset = g.dev, off
		p.Plaintext = buf[maxInlineAAD : maxInlineAAD+pLen : maxInlineAAD+pLen]
		p.Ready = true
		borrowStats.active.Add(1)
		borrowStats.acquired.Add(1)
		borrowStats.bytes.Add(uint64(pLen))
		sdkStats.aesGCM.rx.recordHW(pLen)
	}
	return true
}
