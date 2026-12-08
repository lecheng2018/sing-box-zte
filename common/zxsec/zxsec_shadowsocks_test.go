package zxsec

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"testing"
	"time"

	ss1 "github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	ss2 "github.com/sagernet/sing-shadowsocks2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type echoHandler struct {
	t    *testing.T
	done chan struct{}
}

func (h *echoHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	defer close(h.done)
	defer conn.Close() // releases the server-side SEC sessions
	_, _ = io.Copy(conn, conn)
	return nil
}

func (h *echoHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	return nil
}

func (h *echoHandler) NewError(ctx context.Context, err error) {
	h.t.Log("server error: ", err)
}

// TestShadowsocksStreamsOnSEC drives a vendored sing-shadowsocks2 client
// (sing-box outbound) against a vendored sing-shadowsocks server (sing-box
// inbound) with the mock SEC backend installed, and checks that every TCP
// stream cipher came from the SEC session table and was released on Close.
func TestShadowsocksStreamsOnSEC(t *testing.T) {
	for _, method := range []string{"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"} {
		t.Run(method, func(t *testing.T) {
			table := newMockSecTable(256, 1)
			installMockBackend(t, table)

			handler := &echoHandler{t: t, done: make(chan struct{})}
			var (
				service  ss1.Service
				password string
				err      error
			)
			if len(method) > 4 && method[:4] == "2022" {
				keyLen := 16
				if method == "2022-blake3-aes-256-gcm" {
					keyLen = 32
				}
				psk := make([]byte, keyLen)
				_, _ = rand.Read(psk)
				password = base64.StdEncoding.EncodeToString(psk)
				service, err = shadowaead_2022.NewServiceWithPassword(method, password, 60, handler, nil)
			} else {
				password = "zte-zx279133"
				service, err = shadowaead.NewService(method, nil, password, 60, handler)
			}
			if err != nil {
				t.Fatal(err)
			}
			client, err := ss2.CreateMethod(context.Background(), method, ss2.MethodOptions{Password: password})
			if err != nil {
				t.Fatal(err)
			}

			cRaw, sRaw := net.Pipe()
			go func() {
				if err := service.NewConnection(context.Background(), sRaw, M.Metadata{}); err != nil {
					t.Error("server: ", err)
					sRaw.Close()
					close(handler.done)
				}
			}()
			conn, err := client.DialConn(cRaw, M.ParseSocksaddr("example.com:443"))
			if err != nil {
				t.Fatal(err)
			}
			payload := bytes.Repeat([]byte("SS-on-ZX279133!!"), 1024) // 16 KiB
			go func() { _, _ = conn.Write(payload) }()
			echo := make([]byte, len(payload))
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(conn, echo); err != nil {
				t.Fatal("client read: ", err)
			}
			if !bytes.Equal(echo, payload) {
				t.Fatal("echo mismatch")
			}
			if table.hwSealCalls.Load() == 0 || table.hwOpenCalls.Load() == 0 {
				t.Fatalf("stream did not use SEC AEAD: seal=%d open=%d", table.hwSealCalls.Load(), table.hwOpenCalls.Load())
			}
			if got := currentZXSecStats().AllocAESGCM; got != 4 {
				t.Fatalf("want 4 SEC AES-GCM sessions (client TX/RX + server RX/TX), got %d", got)
			}
			_ = conn.Close()
			<-handler.done
			if n := table.activeCount(); n != 0 {
				t.Fatalf("SEC sessions leaked after Close: %d", n)
			}
		})
	}
}

// TestShadowstreamAESCTROnSEC checks the legacy aes-*-ctr outbound keystream
// (hardware CTR when available) is byte-identical to stdlib AES-CTR.
func TestShadowstreamAESCTROnSEC(t *testing.T) {
	table := newMockSecTable(256, 1)
	installMockBackend(t, table)
	method, err := ss2.CreateMethod(context.Background(), "aes-256-ctr", ss2.MethodOptions{Password: "zte"})
	if err != nil {
		t.Fatal(err)
	}
	cRaw, sRaw := net.Pipe()
	payload := bytes.Repeat([]byte{0xA5}, 4096)
	wire := make([]byte, 16+7+len(payload)) // iv + socks addr(1+4+2) + payload
	readErr := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(sRaw, wire)
		readErr <- err
	}()
	conn, err := method.DialConn(cRaw, M.ParseSocksaddr("1.1.1.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(append([]byte(nil), payload...)); err != nil { // Write encrypts in place
		t.Fatal(err)
	}
	if err := <-readErr; err != nil {
		t.Fatal(err)
	}
	key := legacyKDF([]byte("zte"), 32)
	blk, _ := aes.NewCipher(key)
	plain := make([]byte, len(wire)-16)
	cipher.NewCTR(blk, wire[:16]).XORKeyStream(plain, wire[16:])
	if !bytes.Equal(plain[7:], payload) {
		idx := 0
		for idx < len(payload) && plain[7+idx] == payload[idx] {
			idx++
		}
		t.Fatalf("hardware CTR keystream differs from stdlib at byte %d: %x", idx, plain[:12])
	}
	if currentZXSecStats().AllocAESCTR == 0 {
		t.Fatal("aes-256-ctr did not allocate a SEC CTR session")
	}
	_ = conn.Close()
	_ = sRaw.Close()
	if n := table.activeCount(); n != 0 {
		t.Fatalf("SEC sessions leaked after Close: %d", n)
	}
}

// legacyKDF is EVP_BytesToKey(MD5) as used by legacy Shadowsocks.
func legacyKDF(password []byte, keyLen int) []byte {
	var b, prev []byte
	h := md5.New()
	for len(b) < keyLen {
		h.Write(prev)
		h.Write(password)
		b = h.Sum(b)
		prev = b[len(b)-h.Size():]
		h.Reset()
	}
	return b[:keyLen]
}
