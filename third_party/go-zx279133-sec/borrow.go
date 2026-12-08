package zx279133sec

// PlaintextLease must not be copied. Release it after all plaintext references are gone.
type PlaintextLease struct {
	noCopy noCopy
	dev    *Device
	offset uint32
}

type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}

func (l *PlaintextLease) Active() bool { return l != nil && l.dev != nil }

func (l *PlaintextLease) Release() {
	if l == nil || l.dev == nil {
		return
	}
	dev, offset := l.dev, l.offset
	l.dev = nil
	l.offset = 0
	dev.ReleaseSlot(offset)
	borrowStats.released.Add(1)
	borrowStats.active.Add(-1)
}

// BorrowingAEAD may return arena memory instead of appending to dst. A successful
// borrow remains valid until lease.Release; software fallbacks leave lease inactive.
type BorrowingAEAD interface {
	OpenBorrowed(dst, nonce, ciphertext, additionalData []byte, lease *PlaintextLease) ([]byte, error)
}
