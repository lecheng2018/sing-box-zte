package quic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"github.com/sagernet/quic-go/internal/ackhandler"
	"github.com/sagernet/quic-go/internal/handshake"
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/qerr"
	"github.com/sagernet/quic-go/internal/utils"
	"zte/zx279133sec"
)

type batchPacketOpener struct {
	borrowPacketOpener
	prepared  *handshake.ReceiveBatch
	highest   protocol.PacketNumber
	output    [4][1500]byte
	fallbacks int
}

func (*batchPacketOpener) DecryptHeader(_ []byte, first *byte, pn []byte) {
	*first ^= 0x15
	for i := range pn {
		pn[i] ^= byte(0x71 + i)
	}
}

func (o *batchPacketOpener) DecodePacketNumber(pn protocol.PacketNumber, n protocol.PacketNumberLen) protocol.PacketNumber {
	return protocol.DecodePacketNumber(n, o.highest, pn)
}

func (o *batchPacketOpener) PrepareReceiveBatch(b *handshake.ReceiveBatch) bool {
	for i := 0; i < b.Data.Count; i++ {
		binary.BigEndian.PutUint64(b.Data.Packets[i].Nonce[4:], uint64(b.PacketNumber[i]))
	}
	if hw, ok := o.AEAD.(zx279133sec.BatchBorrowingAEAD); ok {
		if !hw.TryOpenBorrowedBatch(&b.Data) {
			return false
		}
	} else {
		for i := 0; i < b.Data.Count; i++ {
			p := &b.Data.Packets[i]
			p.Plaintext, p.Err = o.AEAD.Open(o.output[i][:0], p.Nonce[:], p.Ciphertext, p.AAD)
			p.Ready = true
		}
	}
	o.prepared = b
	return true
}

func (o *batchPacketOpener) FinishReceiveBatch(b *handshake.ReceiveBatch) {
	if o.prepared == b {
		o.prepared = nil
	}
}

func (o *batchPacketOpener) OpenBorrowed(dst, src []byte, tm monotime.Time, pn protocol.PacketNumber, kp protocol.KeyPhaseBit, ad []byte, lease *zx279133sec.PlaintextLease) ([]byte, error) {
	var out []byte
	var err error
	found := false
	if b := o.prepared; b != nil {
		for i := 0; i < b.Data.Count; i++ {
			p := &b.Data.Packets[i]
			if p.Ready && b.PacketNumber[i] == pn && len(src) == len(p.Ciphertext) && &src[0] == &p.Ciphertext[0] && bytes.Equal(ad, p.AAD) {
				out, err, found, p.Ready = p.Plaintext, p.Err, true, false
				break
			}
		}
	}
	if !found {
		o.fallbacks++
		out, err = o.borrowPacketOpener.OpenBorrowed(dst, src, tm, pn, kp, ad, lease)
	}
	if err != nil {
		return nil, handshake.ErrDecryptionFailed
	}
	o.highest = max(o.highest, pn)
	return out, nil
}

func batchTestAEAD(t *testing.T, hw bool) cipher.AEAD {
	t.Helper()
	if !hw {
		block, err := aes.NewCipher(make([]byte, 16))
		if err != nil {
			t.Fatal(err)
		}
		a, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a, err := zx279133sec.NewAESGCM(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := a.(zx279133sec.BatchBorrowingAEAD); !ok {
		if os.Getenv("ZXSEC_REQUIRE_HW") == "1" {
			t.Fatal("hardware batch unavailable")
		}
		t.Skip("SEC unavailable")
	}
	t.Cleanup(func() { zx279133sec.CloseAEAD(a) })
	return a
}

func makeBatchPacket(a cipher.AEAD, first byte, pn protocol.PacketNumber, plain []byte) []byte {
	n := int(first&3) + 1
	header := make([]byte, 1+n)
	header[0] = first
	for i := 0; i < n; i++ {
		header[n-i] = byte(pn >> (8 * i))
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], uint64(pn))
	out := a.Seal(header, nonce[:], plain, header)
	out[0] ^= 0x15
	for i := 0; i < n; i++ {
		out[1+i] ^= byte(0x71 + i)
	}
	return out
}

func TestSECPacketReceiveBatch(t *testing.T) {
	for _, hw := range []bool{false, true} {
		name := "software-model"
		if hw {
			name = "hardware"
		}
		t.Run(name, func(t *testing.T) {
			a := batchTestAEAD(t, hw)
			sw := batchTestAEAD(t, false)
			plain := bytes.Repeat([]byte{7}, 1200)
			before := zx279133sec.SnapshotTelemetry().Borrow
			for _, tc := range []struct {
				name    string
				highest protocol.PacketNumber
				numbers [4]protocol.PacketNumber
				bad     int
			}{
				{"wrap-reorder-duplicate", 254, [4]protocol.PacketNumber{255, 256, 254, 256}, -1},
				{"bad-first-prediction-fallback", 0, [4]protocol.PacketNumber{127, 0, 1, 2}, 0},
			} {
				t.Run(tc.name, func(t *testing.T) {
					o := &batchPacketOpener{borrowPacketOpener: borrowPacketOpener{AEAD: a}, highest: tc.highest}
					u := newPacketUnpacker(&borrowCryptoSetup{opener: o}, 0)
					var b receiveBatch
					defer b.reset()
					for i, pn := range tc.numbers {
						data := makeBatchPacket(sw, 0x40, pn, plain)
						if i == tc.bad {
							data[len(data)-1] ^= 1
						}
						b.packets[i].data = data
					}
					var original [4][]byte
					for i := range original {
						original[i] = bytes.Clone(b.packets[i].data)
					}
					u.prepareBatch(&b, 4)
					if b.opener == nil {
						t.Fatal("batch not prepared")
					}
					for i := range original {
						if !bytes.Equal(original[i], b.packets[i].data) {
							t.Fatal("protected packet changed during prepare")
						}
						var lease zx279133sec.PlaintextLease
						pn, _, _, got, err := u.UnpackShortHeaderBorrowed(monotime.Now(), b.packets[i].data, &lease)
						if i == tc.bad {
							if !errors.Is(err, handshake.ErrDecryptionFailed) || got != nil || lease.Active() {
								t.Fatalf("bad tag: %v", err)
							}
						} else if err != nil || pn != tc.numbers[i] || !bytes.Equal(got, plain) {
							t.Fatalf("packet %d pn=%d: %v", i, pn, err)
						}
						lease.Release()
					}
					if tc.bad == 0 && o.fallbacks == 0 {
						t.Fatal("prediction mismatch did not fall back")
					}
				})
			}
			t.Run("zero-allocation-prepare-consume", func(t *testing.T) {
				o := &batchPacketOpener{borrowPacketOpener: borrowPacketOpener{AEAD: a}}
				u := newPacketUnpacker(&borrowCryptoSetup{opener: o}, 0)
				var b receiveBatch
				var packets [4][]byte
				for i := range packets {
					packets[i] = makeBatchPacket(sw, 0x43, protocol.PacketNumber(i+1), plain)
				}
				var lease zx279133sec.PlaintextLease
				allocs := testing.AllocsPerRun(100, func() {
					o.highest = 0
					for i := range packets {
						b.packets[i].data = packets[i]
					}
					u.prepareBatch(&b, 4)
					if b.opener == nil {
						panic("batch unavailable")
					}
					for i := range packets {
						_, _, _, got, err := u.UnpackShortHeaderBorrowed(0, packets[i], &lease)
						if err != nil || len(got) != len(plain) {
							panic("invalid plaintext")
						}
						lease.Release()
						packets[i][0] ^= 0x15
						for j := 0; j < 4; j++ {
							packets[i][1+j] ^= byte(0x71 + j)
						}
					}
					b.reset()
				})
				if allocs != 0 {
					t.Fatalf("allocations/batch=%g", allocs)
				}
			})
			t.Run("mixed-and-single-packets", func(t *testing.T) {
				o := &batchPacketOpener{borrowPacketOpener: borrowPacketOpener{AEAD: a}}
				u := newPacketUnpacker(&borrowCryptoSetup{opener: o}, 0)
				var b receiveBatch
				defer b.reset()
				for _, tail := range [][]byte{{0xc0}, {0x40}, nil} {
					b.reset()
					for i := 0; i < 2; i++ {
						b.packets[i].data = makeBatchPacket(sw, 0x43, protocol.PacketNumber(i+1), plain)
					}
					b.packets[2].data = tail
					u.prepareBatch(&b, 4)
					if b.opener == nil || b.crypto.Data.Count != 2 {
						t.Fatal("mixed batch did not stop at non-short packet")
					}
				}
				b.reset()
				b.packets[0].data = makeBatchPacket(sw, 0x43, 1, plain)
				u.prepareBatch(&b, 1)
				if b.opener != nil || b.crypto.Data.Count != 0 {
					t.Fatal("single packet unnecessarily prepared")
				}
				var lease zx279133sec.PlaintextLease
				_, _, _, got, err := u.UnpackShortHeaderBorrowed(0, b.packets[0].data, &lease)
				if err != nil || !bytes.Equal(got, plain) {
					t.Fatalf("single packet fallback: %v", err)
				}
				lease.Release()
			})
			t.Run("error-exit-drains-prefetched-packets", func(t *testing.T) {
				o := &batchPacketOpener{borrowPacketOpener: borrowPacketOpener{AEAD: a}}
				u := newPacketUnpacker(&borrowCryptoSetup{opener: o}, 0)
				c := &Conn{unpacker: u, logger: utils.DefaultLogger, sentPacketHandler: &batchSentHandler{}, connIDManager: &connIDManager{}}
				c.receivedPackets.Init(8)
				var buffers [4]*packetBuffer
				for i := range buffers {
					buffers[i] = getPacketBuffer()
					first := byte(0x43)
					if i == 0 {
						first = 0x5b
					}
					buffers[i].Data = append(buffers[i].Data, makeBatchPacket(sw, first, protocol.PacketNumber(i+1), plain)...)
					c.receivedPackets.PushBack(receivedPacket{data: buffers[i].Data, buffer: buffers[i]})
				}
				_, err := c.handleBatchedPackets(u)
				var transportErr *qerr.TransportError
				if !errors.As(err, &transportErr) || transportErr.ErrorCode != qerr.ProtocolViolation {
					t.Fatalf("reserved bits not rejected: %v", err)
				}
				for _, buf := range buffers {
					if buf.refCount != 0 {
						t.Fatalf("buffer refs=%d", buf.refCount)
					}
				}
				if !c.receivedPackets.Empty() || o.prepared != nil || c.receiveBatch.crypto.Data.Count != 0 {
					t.Fatal("batch cleanup incomplete")
				}
			})
			after := zx279133sec.SnapshotTelemetry().Borrow
			if after.Active != before.Active || after.Acquired-before.Acquired != after.Released-before.Released {
				t.Fatal("batch lease leak")
			}
			if hw && after.Acquired == before.Acquired {
				t.Fatal("hardware not exercised")
			}
		})
	}
}

type batchSentHandler struct{ ackhandler.SentPacketHandler }

func (*batchSentHandler) ReceivedBytes(protocol.ByteCount, monotime.Time) {}
