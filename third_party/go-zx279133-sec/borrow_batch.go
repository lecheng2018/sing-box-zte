package zx279133sec

const MaxBorrowedBatch = 4

type BorrowedPacket struct {
	Nonce      [12]byte
	Ciphertext []byte
	AAD        []byte
	Plaintext  []byte
	Lease      PlaintextLease
	Err        error
	Ready      bool
}

type BorrowedBatch struct {
	Packets [MaxBorrowedBatch]BorrowedPacket
	Count   int
	ops     [MaxBorrowedBatch]Op
	offsets [MaxBorrowedBatch]uint32
	buffers [MaxBorrowedBatch][]byte
	indices [MaxBorrowedBatch]int
}

func (b *BorrowedBatch) Reset() {
	for i := range b.Packets {
		p := &b.Packets[i]
		p.Lease.Release()
		p.Ciphertext, p.AAD, p.Plaintext, p.Err = nil, nil, nil, nil
		p.Ready = false
		clear(p.Nonce[:])
		b.buffers[i] = nil
	}
	b.Count = 0
}

// BatchBorrowingAEAD speculatively authenticates up to four packets. Only Ready
// results may be consumed; all leases must be released even if a result is unused.
type BatchBorrowingAEAD interface {
	TryOpenBorrowedBatch(*BorrowedBatch) bool
}
