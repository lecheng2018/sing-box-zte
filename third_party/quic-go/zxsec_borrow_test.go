package quic

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"github.com/sagernet/quic-go/internal/ackhandler"
	"github.com/sagernet/quic-go/internal/handshake"
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
	"zte/zx279133sec"
)

type borrowPacketOpener struct {
	cipher.AEAD
}

func (*borrowPacketOpener) DecryptHeader([]byte, *byte, []byte) {}
func (*borrowPacketOpener) DecodePacketNumber(pn protocol.PacketNumber, _ protocol.PacketNumberLen) protocol.PacketNumber {
	return pn
}
func (o *borrowPacketOpener) Open(dst, src []byte, _ monotime.Time, pn protocol.PacketNumber, _ protocol.KeyPhaseBit, ad []byte) ([]byte, error) {
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], uint64(pn))
	return o.AEAD.Open(dst, nonce[:], src, ad)
}
func (o *borrowPacketOpener) OpenBorrowed(dst, src []byte, _ monotime.Time, pn protocol.PacketNumber, _ protocol.KeyPhaseBit, ad []byte, lease *zx279133sec.PlaintextLease) ([]byte, error) {
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], uint64(pn))
	if a, ok := o.AEAD.(zx279133sec.BorrowingAEAD); ok {
		return a.OpenBorrowed(dst, nonce[:], src, ad, lease)
	}
	return o.AEAD.Open(dst, nonce[:], src, ad)
}

type borrowCryptoSetup struct {
	handshake.CryptoSetup
	opener handshake.ShortHeaderOpener
}

func (s *borrowCryptoSetup) Get1RTTOpener() (handshake.ShortHeaderOpener, error) {
	return s.opener, nil
}

func TestSECPacketBorrowLifecycle(t *testing.T) {
	a, err := zx279133sec.NewAESGCM(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	defer zx279133sec.CloseAEAD(a)
	u := newPacketUnpacker(&borrowCryptoSetup{opener: &borrowPacketOpener{AEAD: a}}, 0)
	before := zx279133sec.SnapshotTelemetry().Borrow
	packet := func(first byte, plain []byte) []byte {
		header := []byte{first, 0, 0, 0, 10}
		var nonce [12]byte
		nonce[11] = 10
		return a.Seal(header, nonce[:], plain, header)
	}
	now := monotime.Now()
	var lease zx279133sec.PlaintextLease
	_, _, _, got, err := u.UnpackShortHeaderBorrowed(now, packet(0x43, bytes.Repeat([]byte{1}, 1200)), &lease)
	if err != nil || len(got) != 1200 {
		t.Fatalf("valid packet: %v", err)
	}
	lease.Release()
	_, _, _, got, err = u.UnpackShortHeaderBorrowed(now, packet(0x5b, bytes.Repeat([]byte{1}, 1200)), &lease)
	if !errors.Is(err, wire.ErrInvalidReservedBits) || got != nil || lease.Active() {
		t.Fatalf("reserved bits leaked a lease: %v", err)
	}
	_, _, _, got, err = u.UnpackShortHeaderBorrowed(now, packet(0x43, nil), &lease)
	if err == nil || got != nil || lease.Active() {
		t.Fatalf("empty packet accepted: %v", err)
	}
	bad := packet(0x43, bytes.Repeat([]byte{1}, 1200))
	bad[len(bad)-1] ^= 1
	_, _, _, got, err = u.UnpackShortHeaderBorrowed(now, bad, &lease)
	if err == nil || got != nil || lease.Active() {
		t.Fatal("bad tag accepted")
	}
	c := &Conn{unpacker: u, logger: utils.DefaultLogger, receivedPacketHandler: *ackhandler.NewReceivedPacketHandler(utils.DefaultLogger)}
	if err := c.receivedPacketHandler.ReceivedPacket(10, protocol.ECNNon, protocol.Encryption1RTT, now, true); err != nil {
		t.Fatal(err)
	}
	buf := getPacketBuffer()
	buf.Data = append(buf.Data, packet(0x43, bytes.Repeat([]byte{1}, 1200))...)
	processed, err := c.handleShortHeaderPacket(receivedPacket{buffer: buf, data: buf.Data, rcvTime: now}, false, 0)
	if err != nil || processed || c.plaintextLease.Active() || buf.refCount != 0 {
		t.Fatalf("duplicate packet cleanup: processed=%v err=%v refs=%d", processed, err, buf.refCount)
	}
	buf.MaybeRelease()
	after := zx279133sec.SnapshotTelemetry().Borrow
	if after.Active != before.Active || after.Acquired-before.Acquired != after.Released-before.Released {
		t.Fatalf("packet lease leak: before=%+v after=%+v", before, after)
	}
	if os.Getenv("ZXSEC_REQUIRE_HW") == "1" && os.Getenv("ZXSEC_QUIC_RX_COPY") != "1" && after.Acquired == before.Acquired {
		t.Fatal("hardware borrow not exercised")
	}
	t.Logf("duplicate, reserved bits, empty packet and bad tag verified; borrowed=%d active=%d", after.Acquired-before.Acquired, after.Active)
}
