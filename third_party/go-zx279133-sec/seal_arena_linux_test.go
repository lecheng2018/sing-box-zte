//go:build linux

package zx279133sec

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

func sealArenaRound(t testing.TB, g *hwGCM, submit func([]Op) (bool, error)) {
	t.Helper()
	var b SealArena
	if !g.TryAcquireSealArena(&b) {
		t.Fatal("no slot")
	}
	defer b.Release()
	var expected [4][]byte
	var starts, ends [4]int
	pos := 0
	for i, size := range []int{512, 700, 63, 1000} {
		header := []byte{0x43, byte(i), 7, 9, 11, 3, 4}
		plain := bytes.Repeat([]byte{byte(i + 1)}, size)
		var nonce [12]byte
		binary.BigEndian.PutUint64(nonce[4:], uint64(i+1))
		copy(b.Bytes()[pos:], header)
		copy(b.Bytes()[pos+len(header):], plain)
		expected[i] = append(bytes.Clone(header), g.sw.Seal(nil, nonce[:], plain, header)...)
		starts[i], ends[i] = pos, pos+len(expected[i])
		if err := g.QueueSealArena(&b, pos, len(header), size, nonce[:]); err != nil {
			t.Fatal(err)
		}
		pos = ends[i]
	}
	var err error
	if submit == nil {
		err = b.Submit()
	} else {
		err = b.submit(submit)
	}
	if err != nil {
		t.Fatal(err)
	}
	for i := range expected {
		got := b.Bytes()[starts[i]:ends[i]]
		if !bytes.Equal(got, expected[i]) {
			t.Fatalf("ciphertext mismatch packet %d", i)
		}
		bad := bytes.Clone(got[7:])
		bad[len(bad)-1] ^= 1
		var nonce [12]byte
		binary.BigEndian.PutUint64(nonce[4:], uint64(i+1))
		if p, err := g.sw.Open(nil, nonce[:], bad, got[:7]); err == nil || p != nil {
			t.Fatal("bad tag accepted")
		}
	}
	b.Release()
	b.Release()
}

func TestSealArenaSoftwareMock(t *testing.T) {
	for _, keySize := range []int{16, 24, 32} {
		t.Run(fmt.Sprint(keySize), func(t *testing.T) {
			g, d := borrowMock(t, 1, keySize)
			submit := func(ops []Op) (bool, error) {
				for i := range ops {
					op := &ops[i]
					data := d.arena[op.DataOff : op.DataOff+op.PayloadLen+16]
					aad := d.arena[op.AADOff : op.AADOff+uint32(op.AADLen)]
					g.sw.Seal(data[:0], op.IV[:12], data[:op.PayloadLen], aad)
					op.Status = 0
				}
				return true, nil
			}
			sealArenaRound(t, g, submit)
			if len(d.slotPool) != 1 || d.state.Load() != 0 {
				t.Fatal("slot leak")
			}
			var b SealArena
			nonce := make([]byte, 12)
			allocs := testing.AllocsPerRun(1000, func() {
				if !g.TryAcquireSealArena(&b) {
					panic("no slot")
				}
				if err := g.QueueSealArena(&b, 0, 7, 1200, nonce); err != nil {
					panic(err)
				}
				if err := b.submit(submit); err != nil {
					panic(err)
				}
				b.Release()
			})
			if allocs != 0 {
				t.Fatalf("allocs/batch=%g", allocs)
			}
		})
	}
}

func TestSealArenaFailureAndExhaustion(t *testing.T) {
	g, d := borrowMock(t, 1, 16)
	var b, other SealArena
	if !g.TryAcquireSealArena(&b) || g.TryAcquireSealArena(&other) {
		t.Fatal("slot ownership")
	}
	nonce := make([]byte, 12)
	if err := g.QueueSealArena(&b, 0, 8, 1200, nonce); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("partial submission failed")
	calls := 0
	if err := b.submit(func(ops []Op) (bool, error) {
		calls++
		clear(b.buffer[8:100])
		ops[0].Status = 0
		return false, failure
	}); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if err := b.submit(func([]Op) (bool, error) { calls++; return true, nil }); !errors.Is(err, failure) || calls != 1 {
		t.Fatal("failed batch resubmitted")
	}
	if err := g.QueueSealArena(&b, 1300, 8, 600, nonce); err == nil {
		t.Fatal("failed batch accepted plaintext")
	}
	b.Release()
	if !g.TryAcquireSealArena(&b) {
		t.Fatal("slot not returned")
	}
	if err := g.QueueSealArena(&b, 0, 8, 1200, nonce); err != nil {
		t.Fatal(err)
	}
	if err := b.submit(func(ops []Op) (bool, error) { ops[0].Status = -1; return true, nil }); err == nil {
		t.Fatal("failed op accepted")
	}
	b.Release()
	if !g.TryAcquireSealArena(&b) {
		t.Fatal("slot not returned")
	}
	for _, args := range [][3]int{{-1, 8, 1200}, {0, 129, 1200}, {4000, 8, 1200}, {0, 8, -1}} {
		if err := g.QueueSealArena(&b, args[0], args[1], args[2], nonce); err == nil {
			t.Fatal("invalid range accepted")
		}
	}
	g.closed.Store(true)
	if err := g.QueueSealArena(&b, 0, 8, 1200, nonce); err == nil {
		t.Fatal("closed session accepted")
	}
	b.Release()
	if d.state.Load() != 0 {
		t.Fatal("reference leak")
	}
}

func TestSealArenaDeviceClose(t *testing.T) {
	g, d := borrowMock(t, 1, 16)
	var b SealArena
	if !g.TryAcquireSealArena(&b) {
		t.Fatal("no slot")
	}
	done := make(chan error, 1)
	go func() { done <- d.Close() }()
	deadline := time.Now().Add(time.Second)
	for d.state.Load()&closingBit == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-done:
		t.Fatalf("unmapped live slot: %v", err)
	default:
	}
	b.Release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("close did not drain")
	}
}

func TestSealArenaHardware(t *testing.T) {
	for _, keySize := range []int{16, 24, 32} {
		t.Run(fmt.Sprint(keySize), func(t *testing.T) {
			a, err := NewAESGCM(bytes.Repeat([]byte{byte(keySize)}, keySize))
			if err != nil {
				t.Fatal(err)
			}
			g, ok := a.(*hwGCM)
			if !ok {
				if os.Getenv("ZXSEC_REQUIRE_HW") == "1" {
					t.Fatal("SEC unavailable")
				}
				t.Skip("SEC unavailable")
			}
			defer g.Close()
			before := sealArenaStats.active.Load()
			sealArenaRound(t, g, nil)
			var b SealArena
			nonce := make([]byte, 12)
			allocs := testing.AllocsPerRun(1000, func() {
				if !g.TryAcquireSealArena(&b) {
					panic("no slot")
				}
				for i := 0; i < 4; i++ {
					if err := g.QueueSealArena(&b, i*1400, 8, 1200, nonce); err != nil {
						panic(err)
					}
				}
				if err := b.Submit(); err != nil {
					panic(err)
				}
				b.Release()
			})
			if allocs != 0 || sealArenaStats.active.Load() != before {
				t.Fatalf("allocs=%g active=%d", allocs, sealArenaStats.active.Load())
			}
			t.Logf("hardware AES-%d: 4 packet batch, 0 allocations, no leases", keySize*8)
		})
	}
}
