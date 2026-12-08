package quic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"sync"
	"testing"
	"time"
	_ "unsafe"

	"github.com/sagernet/quic-go/internal/handshake"
	"zte/zx279133sec"
)

//go:linkname secTestTLS13 crypto/tls.defaultCipherSuitesTLS13
var secTestTLS13 []uint16

//go:linkname secTestTLS13NoAES crypto/tls.defaultCipherSuitesTLS13NoAES
var secTestTLS13NoAES []uint16

func TestSECQUICLoopback(t *testing.T) {
	original, originalNoAES := secTestTLS13, secTestTLS13NoAES
	defer func() { secTestTLS13, secTestTLS13NoAES = original, originalNoAES }()
	for _, id := range []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384} {
		for _, version := range []Version{Version1, Version2} {
			t.Run(fmt.Sprintf("%x/v%d", id, version), func(t *testing.T) {
				secTestTLS13 = []uint16{id}
				secTestTLS13NoAES = []uint16{id}
				reset := handshake.SetKeyUpdateInterval(64)
				defer reset()
				before := zx279133sec.QUICTelemetryHook().(map[string]any)
				sdkBefore := zx279133sec.SnapshotTelemetry()
				txBefore := zx279133sec.SealArenaTelemetry()
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
				der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
				if err != nil {
					t.Fatal(err)
				}
				pk, err := x509.MarshalECPrivateKey(key)
				if err != nil {
					t.Fatal(err)
				}
				cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: pk}))
				if err != nil {
					t.Fatal(err)
				}
				roots := x509.NewCertPool()
				roots.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
				ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
				defer cancel()
				conf := &Config{Versions: []Version{version}}
				listener, err := ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"sec-test"}}, conf)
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
					var wg sync.WaitGroup
					errs := make(chan error, 4)
					for range 4 {
						stream, err := conn.AcceptStream(ctx)
						if err != nil {
							serverResult <- err
							return
						}
						wg.Add(1)
						go func() {
							defer wg.Done()
							data, err := io.ReadAll(stream)
							if err == nil {
								_, err = stream.Write(data)
							}
							if err == nil {
								err = stream.Close()
							}
							errs <- err
						}()
					}
					wg.Wait()
					for range 4 {
						if err := <-errs; err != nil {
							serverResult <- err
							return
						}
					}
					select {
					case <-conn.Context().Done():
					case <-ctx.Done():
					}
					serverResult <- nil
				}()
				conn, err := DialAddr(ctx, listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "localhost", NextProtos: []string{"sec-test"}}, conf)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.CloseWithError(0, "")
				if got := conn.ConnectionState().TLS.CipherSuite; got != id {
					t.Fatalf("suite %x", got)
				}
				var wg sync.WaitGroup
				errs := make(chan error, 4)
				for i := range 4 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						stream, err := conn.OpenStreamSync(ctx)
						if err != nil {
							errs <- err
							return
						}
						plain := bytes.Repeat([]byte{byte(i + 1)}, 256*1024)
						_, err = stream.Write(plain)
						if err == nil {
							err = stream.Close()
						}
						var received []byte
						if err == nil {
							if os.Getenv("ZXSEC_TEST_STREAM_BORROW") == "1" {
								var segments [16][]byte
								for err == nil {
									var count int
									count, err = stream.ReadBorrowed(segments[:])
									for _, segment := range segments[:count] {
										received = append(received, segment...)
									}
									if count > 0 {
										stream.ReleaseReadBorrowed()
									}
									clear(segments[:])
								}
								if err == io.EOF {
									err = nil
								}
							} else {
								received, err = io.ReadAll(stream)
							}
						}
						if err == nil && !bytes.Equal(plain, received) {
							err = fmt.Errorf("echo mismatch")
						}
						errs <- err
					}()
				}
				wg.Wait()
				for range 4 {
					if err := <-errs; err != nil {
						t.Fatal(err)
					}
				}
				conn.CloseWithError(0, "")
				if err := <-serverResult; err != nil {
					t.Fatal(err)
				}
				deadline := time.Now().Add(3 * time.Second)
				var after map[string]any
				for {
					after = zx279133sec.QUICTelemetryHook().(map[string]any)
					if after["active_hw_aeads"] == before["active_hw_aeads"] || time.Now().After(deadline) {
						break
					}
					time.Sleep(time.Millisecond)
				}
				if after["active_hw_aeads"] != before["active_hw_aeads"] {
					t.Fatalf("session leak: before=%v after=%v", before, after)
				}
				updates := after["key_updates"].(uint64) - before["key_updates"].(uint64)
				if updates == 0 {
					t.Fatal("key update not exercised")
				}
				sdkAfter := zx279133sec.SnapshotTelemetry()
				hw := sdkAfter.AESGCM.TX.HWOps + sdkAfter.AESGCM.RX.HWOps - sdkBefore.AESGCM.TX.HWOps - sdkBefore.AESGCM.RX.HWOps
				borrowed := sdkAfter.Borrow.Acquired - sdkBefore.Borrow.Acquired
				if sdkAfter.Borrow.Active != sdkBefore.Borrow.Active || borrowed != sdkAfter.Borrow.Released-sdkBefore.Borrow.Released {
					t.Fatalf("borrow leak: before=%+v after=%+v", sdkBefore.Borrow, sdkAfter.Borrow)
				}
				if os.Getenv("ZXSEC_REQUIRE_HW") == "1" {
					if hw == 0 || os.Getenv("ZXSEC_QUIC_RX_COPY") != "1" && borrowed == 0 {
						t.Fatal("required hardware / borrow path not exercised")
					}
				}
				if os.Getenv("ZXSEC_QUIC_RX_COPY") == "1" && borrowed != 0 {
					t.Fatal("copy override borrowed plaintext")
				}
				txAfter := zx279133sec.SealArenaTelemetry()
				if txAfter["active"] != txBefore["active"] || txAfter["acquired"].(uint64)-txBefore["acquired"].(uint64) != txAfter["released"].(uint64)-txBefore["released"].(uint64) {
					t.Fatalf("TX arena leak: before=%v after=%v", txBefore, txAfter)
				}
				txPackets := txAfter["packets"].(uint64) - txBefore["packets"].(uint64)
				if txArenaEnabled && os.Getenv("ZXSEC_REQUIRE_HW") == "1" && txPackets == 0 {
					t.Fatal("TX arena not exercised")
				}
				t.Logf("verified 4 concurrent streams, 1 MiB echo, key_updates=%d hardware_ops=%d borrowed=%d active_borrows=%d active_hw_aeads=%v tx_arena_packets=%d", updates, hw, borrowed, sdkAfter.Borrow.Active, after["active_hw_aeads"], txPackets)
			})
		}
	}
}
