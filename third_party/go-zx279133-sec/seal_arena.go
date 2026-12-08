package zx279133sec

import "sync/atomic"

const MaxSealArenaBatch = 4

// SealArena owns one slot until Release, including after encryption completes.
// It is not safe for concurrent use and must not be copied.
type SealArena struct {
	noCopy noCopy
	dev    *Device
	offset uint32
	buffer []byte
	ops    [MaxSealArenaBatch]Op
	count  int
	used   int
	failed error
}

type ArenaSealingAEAD interface {
	TryAcquireSealArena(*SealArena) bool
	QueueSealArena(*SealArena, int, int, int, []byte) error
}

var sealArenaStats struct {
	acquired atomic.Uint64
	released atomic.Uint64
	active   atomic.Int64
	packets  atomic.Uint64
	batches  atomic.Uint64
	failed   atomic.Uint64
}

func (b *SealArena) Bytes() []byte { return b.buffer }
func (b *SealArena) Active() bool  { return b.dev != nil }

func (b *SealArena) Submit() error {
	return b.submit(b.dev.SubmitBatch)
}

func (b *SealArena) submit(submit func([]Op) (bool, error)) error {
	if b.failed != nil {
		return b.failed
	}
	if b.count == 0 {
		return nil
	}
	sdkStats.batch.recordSubmit(b.count)
	_, err := submit(b.ops[:b.count])
	sealArenaStats.batches.Add(1)
	for i := 0; i < b.count; i++ {
		if err == nil && b.ops[i].Status != 0 {
			err = ErrUnavailable
		}
	}
	if err != nil {
		b.failed = err
		sealArenaStats.failed.Add(1)
		return err
	}
	for i := 0; i < b.count; i++ {
		sdkStats.aesGCM.tx.recordHW(int(b.ops[i].PayloadLen))
	}
	sealArenaStats.packets.Add(uint64(b.count))
	clear(b.ops[:b.count])
	b.count = 0
	return nil
}

func (b *SealArena) Release() {
	if b.dev == nil {
		return
	}
	dev, offset := b.dev, b.offset
	clear(b.buffer[:b.used])
	b.dev, b.buffer = nil, nil
	b.offset, b.count, b.used, b.failed = 0, 0, 0, nil
	clear(b.ops[:])
	dev.ReleaseSlot(offset)
	sealArenaStats.released.Add(1)
	sealArenaStats.active.Add(-1)
}

func SealArenaTelemetry() map[string]any {
	return map[string]any{
		"acquired": sealArenaStats.acquired.Load(),
		"released": sealArenaStats.released.Load(),
		"active":   sealArenaStats.active.Load(),
		"packets":  sealArenaStats.packets.Load(),
		"batches":  sealArenaStats.batches.Load(),
		"failed":   sealArenaStats.failed.Load(),
	}
}
