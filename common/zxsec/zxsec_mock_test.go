package zxsec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"zte/zx279133sec"
)

// Mock SEC backend ported from mihomo-zte hub/zxsec_test.go: models the
// 256-slot hardware session table; crypto itself is stdlib software.
// mockSecTable models the 256-slot hardware session table of /dev/zx279133-sec.
type mockSecTable struct {
	info        zx279133sec.Info
	mu          sync.Mutex
	maxSessions int
	inUse       map[uint32]uint32
	seenAlg     map[uint32]uint64
	nextID      uint32
	allocCount  atomic.Uint64
	freeCount   atomic.Uint64
	enospcCount atomic.Uint64
	hwSealCalls atomic.Uint64
	hwOpenCalls atomic.Uint64
}

func newMockSecTable(maxSessions int, queueID uint32) *mockSecTable {
	return &mockSecTable{
		info: zx279133sec.Info{
			ABIVersion:  zx279133sec.ABIVersion,
			MaxSessions: uint32(maxSessions),
			MaxBatch:    zx279133sec.MaxBatch,
			ArenaSize:   zx279133sec.LowMemArenaSize,
			SlotSize:    64 * 1024,
			QueueID:     queueID,
			AlgMask: (1 << zx279133sec.AlgAES128GCM) |
				(1 << zx279133sec.AlgAES192GCM) |
				(1 << zx279133sec.AlgAES256GCM) |
				(1 << zx279133sec.AlgAES128CCM) |
				(1 << zx279133sec.AlgAES128CTR) |
				(1 << zx279133sec.AlgAES192CTR) |
				(1 << zx279133sec.AlgAES256CTR) |
				(1 << zx279133sec.AlgAES128CBC) |
				(1 << zx279133sec.AlgAES192CBC) |
				(1 << zx279133sec.AlgAES256CBC) |
				(1 << zx279133sec.AlgHMACSHA256),
		},
		maxSessions: maxSessions,
		inUse:       make(map[uint32]uint32, maxSessions),
		seenAlg:     make(map[uint32]uint64, 4),
	}
}

func (m *mockSecTable) Info() zx279133sec.Info {
	return m.info
}

func (m *mockSecTable) activeCount() int {
	m.mu.Lock()
	n := len(m.inUse)
	m.mu.Unlock()
	return n
}

func (m *mockSecTable) algAllocations(alg uint32) uint64 {
	m.mu.Lock()
	c := m.seenAlg[alg]
	m.mu.Unlock()
	return c
}

func (m *mockSecTable) NewAESGCM(alg uint32, key []byte) (cipher.AEAD, bool, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, false, err
	}
	sw, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, false, err
	}
	if (m.info.AlgMask & (uint64(1) << alg)) == 0 {
		return sw, false, zx279133sec.ErrUnavailable
	}

	m.mu.Lock()
	if len(m.inUse) >= m.maxSessions {
		m.mu.Unlock()
		m.enospcCount.Add(1)
		return sw, false, syscall.ENOSPC
	}
	m.nextID++
	sid := m.nextID
	m.inUse[sid] = alg
	m.seenAlg[alg]++
	m.mu.Unlock()

	m.allocCount.Add(1)
	return &mockHWAEAD{
		AEAD:       sw,
		table:      m,
		sessID:     sid,
		minHWBytes: zx279133sec.RecommendedMinHWBytes(m.info.QueueID, 0),
	}, true, nil
}

type mockHWAEAD struct {
	cipher.AEAD
	table      *mockSecTable
	sessID     uint32
	minHWBytes int
	closed     atomic.Bool
}

func (a *mockHWAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(plaintext) >= a.minHWBytes && !a.closed.Load() {
		a.table.hwSealCalls.Add(1)
	}
	return a.AEAD.Seal(dst, nonce, plaintext, additionalData)
}

func (a *mockHWAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(ciphertext)-a.Overhead() >= a.minHWBytes && !a.closed.Load() {
		a.table.hwOpenCalls.Add(1)
	}
	return a.AEAD.Open(dst, nonce, ciphertext, additionalData)
}

func (a *mockHWAEAD) Close() error {
	if !a.closed.CompareAndSwap(false, true) {
		return nil
	}
	a.table.freeSession(a.sessID)
	return nil
}

func (m *mockSecTable) allocSession(alg uint32) (uint32, error) {
	if (m.info.AlgMask & (uint64(1) << alg)) == 0 {
		return 0, zx279133sec.ErrUnavailable
	}
	m.mu.Lock()
	if len(m.inUse) >= m.maxSessions {
		m.mu.Unlock()
		m.enospcCount.Add(1)
		return 0, syscall.ENOSPC
	}
	m.nextID++
	sid := m.nextID
	m.inUse[sid] = alg
	m.seenAlg[alg]++
	m.mu.Unlock()
	m.allocCount.Add(1)
	return sid, nil
}

func (m *mockSecTable) freeSession(sid uint32) {
	m.mu.Lock()
	if _, existed := m.inUse[sid]; existed {
		delete(m.inUse, sid)
		m.freeCount.Add(1)
	}
	m.mu.Unlock()
}

func (m *mockSecTable) NewAESCCM(key []byte, tagSize int) (cipher.AEAD, bool, error) {
	sw, err := zx279133sec.NewSoftwareAESCCM(key, tagSize)
	if err != nil {
		return nil, false, err
	}
	sid, err := m.allocSession(zx279133sec.AlgAES128CCM)
	if err != nil {
		return sw, false, err
	}
	return &mockHWAEAD{
		AEAD:       sw,
		table:      m,
		sessID:     sid,
		minHWBytes: zx279133sec.RecommendedMinHWBytes(m.info.QueueID, 0),
	}, true, nil
}

func (m *mockSecTable) NewAESCTR(alg uint32, key, iv []byte) (cipher.Stream, bool, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, false, err
	}
	sw := cipher.NewCTR(blk, iv)
	sid, err := m.allocSession(alg)
	if err != nil {
		return sw, false, err
	}
	return &mockHWStream{Stream: sw, table: m, sessID: sid}, true, nil
}

func (m *mockSecTable) NewAESCBC(alg uint32, key, iv []byte, decrypt bool) (zx279133sec.CBCMode, bool, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, false, err
	}
	var bm cipher.BlockMode
	if decrypt {
		bm = cipher.NewCBCDecrypter(blk, iv)
	} else {
		bm = cipher.NewCBCEncrypter(blk, iv)
	}
	sw := bm.(zx279133sec.CBCMode)
	sid, err := m.allocSession(alg)
	if err != nil {
		return sw, false, err
	}
	return &mockHWCBC{CBCMode: sw, blk: blk, decrypt: decrypt, table: m, sessID: sid}, true, nil
}

func (m *mockSecTable) NewHMACSHA256(key []byte) (hash.Hash, bool, error) {
	sw := hmac.New(sha256.New, key)
	sid, err := m.allocSession(zx279133sec.AlgHMACSHA256)
	if err != nil {
		return sw, false, err
	}
	return &mockHWHash{Hash: sw, table: m, sessID: sid}, true, nil
}

type mockHWStream struct {
	cipher.Stream
	table  *mockSecTable
	sessID uint32
	closed atomic.Bool
}

func (s *mockHWStream) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		s.table.freeSession(s.sessID)
	}
	return nil
}

type mockHWCBC struct {
	zx279133sec.CBCMode
	blk     cipher.Block
	decrypt bool
	table   *mockSecTable
	sessID  uint32
	closed  atomic.Bool
}

func (c *mockHWCBC) CryptWithIV(dst, src, iv []byte) {
	if c.decrypt {
		cipher.NewCBCDecrypter(c.blk, iv).CryptBlocks(dst, src)
	} else {
		cipher.NewCBCEncrypter(c.blk, iv).CryptBlocks(dst, src)
	}
}

func (c *mockHWCBC) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.table.freeSession(c.sessID)
	}
	return nil
}

type mockHWHash struct {
	hash.Hash
	table  *mockSecTable
	sessID uint32
	closed atomic.Bool
}

func (h *mockHWHash) Close() error {
	if h.closed.CompareAndSwap(false, true) {
		h.table.freeSession(h.sessID)
	}
	return nil
}

func installMockBackend(t testing.TB, table *mockSecTable) {
	t.Helper()
	t.Setenv(zx279133sec.EnvNoHWSEC, "0")
	resetZXSecStats()
	initZXSecWithOpener(func() (zxsecBackend, error) {
		return table, nil
	})
	t.Cleanup(func() {
		initZXSecWithOpener(nil)
		resetZXSecStats()
	})
}
