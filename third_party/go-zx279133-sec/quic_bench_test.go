package zx279133sec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"sync/atomic"
	"syscall"
	"testing"
)

func quicBenchCPU() int64 {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		panic(err)
	}
	return usage.Utime.Sec*1e9 + usage.Utime.Usec*1e3 + usage.Stime.Sec*1e9 + usage.Stime.Usec*1e3
}

func BenchmarkQUICPacketAEAD(b *testing.B) {
	for _, keySize := range []int{16, 32} {
		for _, size := range []int{512, 1200, 1350, 4096} {
			for _, operation := range []string{"seal", "open"} {
				for _, backend := range []string{"software", "sec"} {
					for _, parallel := range []bool{false, true} {
						name := fmt.Sprintf("AES%d/%d/%s/%s/parallel=%t", keySize*8, size, operation, backend, parallel)
						b.Run(name, func(b *testing.B) {
							if backend == "sec" {
								if _, err := DefaultDevice(); err != nil {
									b.Skipf("SEC unavailable: %v", err)
								}
							}
							var failed atomic.Bool
							worker := func(next func() bool) {
								key := make([]byte, keySize)
								if _, err := rand.Read(key); err != nil {
									failed.Store(true)
									return
								}
								block, err := aes.NewCipher(key)
								if err != nil {
									failed.Store(true)
									return
								}
								reference, err := cipher.NewGCM(block)
								if err != nil {
									failed.Store(true)
									return
								}
								var aead cipher.AEAD = reference
								if backend == "sec" {
									aead, err = NewAESGCM(key)
									if err != nil {
										failed.Store(true)
										return
									}
									if _, ok := aead.(io.Closer); !ok {
										failed.Store(true)
										return
									}
									defer CloseAEAD(aead)
								}
								plain := bytes.Repeat([]byte{0x5a}, size)
								aad := bytes.Repeat([]byte{0x3c}, 22)
								var nonce [12]byte
								ciphertext := reference.Seal(nil, nonce[:], plain, aad)
								got := aead.Seal(nil, nonce[:], plain, aad)
								if !bytes.Equal(got, ciphertext) {
									failed.Store(true)
									return
								}
								decoded, err := aead.Open(nil, nonce[:], ciphertext, aad)
								if err != nil || !bytes.Equal(decoded, plain) {
									failed.Store(true)
									return
								}
								out := make([]byte, 0, size+aead.Overhead())
								var sequence uint64
								for next() {
									if operation == "seal" {
										sequence++
										binary.BigEndian.PutUint64(nonce[4:], sequence)
										out = aead.Seal(out[:0], nonce[:], plain, aad)
									} else {
										out, err = aead.Open(out[:0], nonce[:], ciphertext, aad)
										if err != nil {
											failed.Store(true)
											return
										}
									}
								}
							}
							before := SnapshotTelemetry().AESGCM
							b.SetBytes(int64(size))
							b.ResetTimer()
							cpuBefore := quicBenchCPU()
							if parallel {
								b.RunParallel(func(pb *testing.PB) { worker(pb.Next) })
							} else {
								i := 0
								worker(func() bool { i++; return i <= b.N })
							}
							cpuElapsed := quicBenchCPU() - cpuBefore
							b.StopTimer()
							if failed.Load() {
								b.Fatal("AEAD correctness, hardware allocation, or operation failed")
							}
							after := SnapshotTelemetry().AESGCM
							var hw, sw uint64
							if operation == "seal" {
								hw = after.TX.HWOps - before.TX.HWOps
								sw = after.TX.SWOps - before.TX.SWOps
							} else {
								hw = after.RX.HWOps - before.RX.HWOps
								sw = after.RX.SWOps - before.RX.SWOps
							}
							if backend == "sec" {
								if hw == 0 || sw != 0 {
									b.Fatalf("hardware path not exclusive: hw=%d sw=%d", hw, sw)
								}
								b.ReportMetric(float64(hw)*100/float64(hw+sw), "hw-percent")
							}
							b.ReportMetric(float64(cpuElapsed)/float64(b.N), "cpu-ns/op")
						})
					}
				}
			}
		}
	}
}
