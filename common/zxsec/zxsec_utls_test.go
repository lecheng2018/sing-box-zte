//go:build with_utls

package zxsec

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"testing"

	utls "github.com/metacubex/utls"
)

// TestUTLSUpgradeWithMockSEC covers the uTLS / REALITY client record layer
// (sing-box utls_client.go wraps *utls.UConn; the resolver unwraps it).
func TestUTLSUpgradeWithMockSEC(t *testing.T) {
	for _, hello := range []utls.ClientHelloID{utls.HelloGolang, utls.HelloChrome_Auto} {
		t.Run(hello.Str(), func(t *testing.T) {
			table := newMockSecTable(256, 1)
			installMockBackend(t, table)
			cert := testCertificate(t)
			// Real loopback TCP: browser fingerprints deadlock on synchronous net.Pipe.
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			cRaw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			sRaw, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			server := tls.Server(sRaw, &tls.Config{Certificates: []tls.Certificate{cert}})
			payload := bytes.Repeat([]byte("uTLS-on-ZX279133"), 512)
			errCh := make(chan error, 1)
			go func() {
				buf := make([]byte, len(payload))
				if _, err := io.ReadFull(server, buf); err != nil {
					errCh <- err
					return
				}
				_, err := server.Write(buf)
				errCh <- err
			}()
			client := utls.UClient(cRaw, &utls.Config{InsecureSkipVerify: true, ServerName: "zxsec.test"}, hello)
			if err := client.Handshake(); err != nil {
				t.Fatal(err)
			}
			if got := UpgradeTLSConn(client); got != net.Conn(client) {
				t.Fatalf("outer conn replaced: %T", got)
			}
			st := currentZXSecTLSStats()
			suite := client.ConnectionState().CipherSuite
			if suite == tls.TLS_CHACHA20_POLY1305_SHA256 {
				if st.SkipNonHWSuite != 1 {
					t.Fatalf("chacha must be skipped: %+v", st)
				}
			} else if st.UpgradeOKGCM != 1 || table.activeCount() != 2 {
				t.Fatalf("uTLS upgrade failed (suite %#x): %+v active=%d", suite, st, table.activeCount())
			}
			if _, err := client.Write(payload); err != nil {
				t.Fatal(err)
			}
			echo := make([]byte, len(payload))
			if _, err := io.ReadFull(client, echo); err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; err != nil || !bytes.Equal(echo, payload) {
				t.Fatalf("echo failed: %v", err)
			}
			go func() { _, _ = io.Copy(io.Discard, server) }()
			_ = client.Close()
			_ = server.Close()
			if table.activeCount() != 0 {
				t.Fatalf("leak: %d", table.activeCount())
			}
		})
	}
}
