package zxsec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"

	"zte/zx279133sec"
)

type borrowingProbe struct {
	cipher.AEAD
	calls int
}

func (p *borrowingProbe) OpenBorrowed(dst, nonce, ciphertext, aad []byte, lease *zx279133sec.PlaintextLease) ([]byte, error) {
	p.calls++
	return p.AEAD.Open(dst, nonce, ciphertext, aad)
}

func TestTrackedBorrowForwarding(t *testing.T) {
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	sw, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	probe := &borrowingProbe{AEAD: sw}
	for _, backend := range []cipher.AEAD{probe, sw} {
		tracked := &trackedZXSecAEAD{AEAD: backend}
		plain := bytes.Repeat([]byte{7}, 1200)
		nonce := make([]byte, 12)
		ct := sw.Seal(nil, nonce, plain, nil)
		var lease zx279133sec.PlaintextLease
		got, err := tracked.OpenBorrowed(nil, nonce, ct, nil, &lease)
		if err != nil || !bytes.Equal(got, plain) || lease.Active() {
			t.Fatalf("forward / fallback: %v", err)
		}
		ct[len(ct)-1] ^= 1
		got, err = tracked.OpenBorrowed(nil, nonce, ct, nil, &lease)
		if err == nil || got != nil || lease.Active() {
			t.Fatal("bad tag delivered plaintext")
		}
	}
	if probe.calls != 2 {
		t.Fatalf("borrow interface hidden: calls=%d", probe.calls)
	}
}

type arenaForwardProbe struct {
	cipher.AEAD
	acquired int
	queued   int
}

func (p *arenaForwardProbe) TryAcquireSealArena(*zx279133sec.SealArena) bool {
	p.acquired++
	return true
}

func (p *arenaForwardProbe) QueueSealArena(_ *zx279133sec.SealArena, start, headerLen, plainLen int, nonce []byte) error {
	p.queued++
	if start != 13 || headerLen != 7 || plainLen != 1200 || len(nonce) != 12 || nonce[0] != 9 {
		return zx279133sec.ErrInvalidArg
	}
	return nil
}

func TestTrackedSealArenaForwarding(t *testing.T) {
	probe := &arenaForwardProbe{}
	tracked := &trackedZXSecAEAD{AEAD: probe}
	var arena zx279133sec.SealArena
	nonce := make([]byte, 12)
	nonce[0] = 9
	if !tracked.TryAcquireSealArena(&arena) {
		t.Fatal("arena capability hidden")
	}
	if err := tracked.QueueSealArena(&arena, 13, 7, 1200, nonce); err != nil {
		t.Fatal(err)
	}
	tracked.closed.Store(true)
	if tracked.TryAcquireSealArena(&arena) || tracked.QueueSealArena(&arena, 13, 7, 1200, nonce) == nil {
		t.Fatal("closed session accepted arena")
	}
	if probe.acquired != 1 || probe.queued != 1 {
		t.Fatal("wrong arena forwarding count")
	}
	tracked = &trackedZXSecAEAD{}
	if tracked.TryAcquireSealArena(&arena) || tracked.QueueSealArena(&arena, 13, 7, 1200, nonce) == nil {
		t.Fatal("unavailable arena accepted")
	}
}
