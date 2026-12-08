package quic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/handshake"
	"zte/zx279133sec"
)

func TestSECDatagramLoopback(t *testing.T) {
	original, originalNoAES := secTestTLS13, secTestTLS13NoAES
	defer func() { secTestTLS13, secTestTLS13NoAES = original, originalNoAES }()
	for _, id := range []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384} {
		for _, version := range []Version{Version1, Version2} {
			t.Run(fmt.Sprintf("%x/v%d", id, version), func(t *testing.T) {
				secTestTLS13, secTestTLS13NoAES = []uint16{id}, []uint16{id}
				reset := handshake.SetKeyUpdateInterval(32)
				defer reset()
				before := zx279133sec.SnapshotTelemetry()
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
				der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
				if err != nil {
					t.Fatal(err)
				}
				cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
				roots := x509.NewCertPool()
				parsed, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				roots.AddCert(parsed)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				conf := &Config{Versions: []Version{version}, EnableDatagrams: true}
				listener, err := ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"sec-datagram-test"}}, conf)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				serverResult := make(chan error, 1)
				go func() {
					conn, err := listener.Accept(ctx)
					if err != nil {
						serverResult <- err
						return
					}
					defer conn.CloseWithError(0, "")
					for range 256 {
						data, err := conn.ReceiveDatagram(ctx)
						if err == nil {
							err = conn.SendDatagram(data)
						}
						if err != nil {
							serverResult <- err
							return
						}
					}
					_, err = conn.ReceiveDatagram(ctx)
					if err == nil {
						err = fmt.Errorf("receive after peer close succeeded")
					} else if ctx.Err() == nil {
						err = nil
					}
					serverResult <- err
				}()
				conn, err := DialAddr(ctx, listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "localhost", NextProtos: []string{"sec-datagram-test"}}, conf)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.CloseWithError(0, "")
				var held, expectedHeld []byte
				for i := range 256 {
					payload := bytes.Repeat([]byte{byte(i)}, 1100)
					if err := conn.SendDatagram(payload); err != nil {
						t.Fatal(err)
					}
					got, err := conn.ReceiveDatagram(ctx)
					if err != nil || !bytes.Equal(got, payload) {
						t.Fatalf("datagram %d mismatch: %v", i, err)
					}
					if i == 0 {
						held, expectedHeld = got, bytes.Clone(payload)
					}
				}
				conn.CloseWithError(0, "abort outstanding datagram receive")
				if err := <-serverResult; err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(held, expectedHeld) {
					t.Fatal("received datagram outlived arena / packet ownership")
				}
				deadline := time.Now().Add(3 * time.Second)
				var after zx279133sec.TelemetrySnapshot
				for {
					after = zx279133sec.SnapshotTelemetry()
					if after.Borrow.Active == before.Borrow.Active && after.Borrow.Acquired-before.Borrow.Acquired == after.Borrow.Released-before.Borrow.Released {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("borrow leak: before=%+v after=%+v", before.Borrow, after.Borrow)
					}
					time.Sleep(time.Millisecond)
				}
				borrowed := after.Borrow.Acquired - before.Borrow.Acquired
				if os.Getenv("ZXSEC_REQUIRE_HW") == "1" && os.Getenv("ZXSEC_QUIC_RX_COPY") != "1" && borrowed == 0 {
					t.Fatal("hardware borrow path not exercised")
				}
				t.Logf("256 DATAGRAM echoes verified; borrowed=%d active=%d", borrowed, after.Borrow.Active)
			})
		}
	}
}
