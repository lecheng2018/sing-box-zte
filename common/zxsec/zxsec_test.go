package zxsec

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"os"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"

	"zte/zx279133sec"
)

func testCertificate(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "zxsec.test"},
		DNSNames:     []string{"zxsec.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// tlsEcho runs a crypto/tls client+server over net.Pipe, upgrades BOTH ends
// with UpgradeTLSConn (as sing-box's common/tls does after handshakes), and
// echoes payload through the (possibly hardware-upgraded) record layers.
func tlsEcho(t *testing.T, version uint16, suites []uint16, payload []byte) (client, server *tls.Conn) {
	t.Helper()
	cert := testCertificate(t)
	cRaw, sRaw := net.Pipe()
	srvCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: version, MaxVersion: version, CipherSuites: suites}
	cliCfg := &tls.Config{InsecureSkipVerify: true, ServerName: "zxsec.test", MinVersion: version, MaxVersion: version, CipherSuites: suites}
	server = tls.Server(sRaw, srvCfg)
	client = tls.Client(cRaw, cliCfg)

	errCh := make(chan error, 1)
	go func() {
		if err := server.Handshake(); err != nil {
			errCh <- err
			return
		}
		if got := UpgradeTLSConn(server); got != net.Conn(server) {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(server, buf); err != nil {
			errCh <- err
			return
		}
		_, err := server.Write(buf)
		errCh <- err
	}()
	if err := client.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if got := UpgradeTLSConn(client); got != net.Conn(client) {
		t.Fatalf("UpgradeTLSConn replaced the outer conn: %T", got)
	}
	if _, err := client.Write(payload); err != nil {
		t.Fatalf("client write: %v", err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server: %v", err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatal("echo mismatch")
	}
	return client, server
}

func closeTLSPair(client, server *tls.Conn) {
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, server)
		_ = server.Close()
		close(done)
	}()
	_ = client.Close()
	<-done
}

func TestTLSUpgradeGCMWithMockSEC(t *testing.T) {
	cases := []struct {
		name    string
		version uint16
		suites  []uint16
	}{
		{"TLS1.3", tls.VersionTLS13, nil},
		{"TLS1.2-ECDHE-AES128-GCM", tls.VersionTLS12, []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}},
		{"TLS1.2-ECDHE-AES256-GCM", tls.VersionTLS12, []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			table := newMockSecTable(256, 1)
			installMockBackend(t, table)
			payload := bytes.Repeat([]byte("ZX279133-SEC-TLS"), 1024) // 16 KiB records -> hardware path
			client, server := tlsEcho(t, tc.version, tc.suites, payload)

			st := currentZXSecTLSStats()
			if st.UpgradeOKGCM != 2 {
				t.Fatalf("want 2 GCM upgrades (client+server), got %+v", st)
			}
			if table.activeCount() != 4 {
				t.Fatalf("want 4 live SEC sessions (2 conns x TX/RX), got %d", table.activeCount())
			}
			if table.hwSealCalls.Load() == 0 || table.hwOpenCalls.Load() == 0 {
				t.Fatalf("records did not go through the SEC AEAD: seal=%d open=%d", table.hwSealCalls.Load(), table.hwOpenCalls.Load())
			}
			closeTLSPair(client, server)
			if table.activeCount() != 0 {
				t.Fatalf("SEC sessions leaked after Close: %d", table.activeCount())
			}
			if s := currentZXSecStats(); s.ActiveSessions != 0 || s.TotalAllocated != 4 || s.TotalReleased != 4 {
				t.Fatalf("session telemetry mismatch: %+v", s)
			}
		})
	}
}

func TestTLSUpgradeCBCWithMockSEC(t *testing.T) {
	table := newMockSecTable(256, 1)
	installMockBackend(t, table)
	payload := bytes.Repeat([]byte("cbc-sha1-record!"), 512)
	client, server := tlsEcho(t, tls.VersionTLS12, []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}, payload)
	st := currentZXSecTLSStats()
	if st.UpgradeOKCBC != 2 {
		t.Fatalf("want 2 CBC upgrades, got %+v", st)
	}
	closeTLSPair(client, server)
	if table.activeCount() != 0 {
		t.Fatalf("SEC sessions leaked after Close: %d", table.activeCount())
	}
}

func TestTLSChaChaIsSkipped(t *testing.T) {
	table := newMockSecTable(256, 1)
	installMockBackend(t, table)
	client, server := tlsEcho(t, tls.VersionTLS12, []uint16{tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256}, []byte("hello"))
	defer closeTLSPair(client, server)
	st := currentZXSecTLSStats()
	if st.SkipNonHWSuite != 2 || st.UpgradeOKGCM != 0 || table.activeCount() != 0 {
		t.Fatalf("ChaCha20 must stay in software: %+v active=%d", st, table.activeCount())
	}
	if st.NonHWSuites["TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"] != 2 {
		t.Fatalf("non_hw_suites not recorded: %+v", st.NonHWSuites)
	}
}

func TestTLSWithoutDeviceIsNoop(t *testing.T) {
	// No backend: this is what every non-ZTE host sees.
	initZXSecWithOpener(func() (zxsecBackend, error) { return nil, zx279133sec.ErrUnavailable })
	t.Cleanup(func() { initZXSecWithOpener(nil); resetZXSecStats() })
	resetZXSecStats()
	client, server := tlsEcho(t, tls.VersionTLS13, nil, bytes.Repeat([]byte{1}, 4096))
	closeTLSPair(client, server)
	// Without a device the SDK hook is never installed, so the glue is not even entered.
	if zx279133sec.UpgradeTLSConnHook != nil || zx279133sec.NewAESGCMHook != nil {
		t.Fatal("hooks must stay unset without a SEC device")
	}
	if st := currentZXSecTLSStats(); st.UpgradeOKGCM != 0 || currentZXSecStats().TotalAllocated != 0 {
		t.Fatalf("unexpected hardware activity without device: %+v", st)
	}
	if Enabled() {
		t.Fatal("Enabled() must be false without a device")
	}
}

func TestDisabledByEnv(t *testing.T) {
	t.Setenv(zx279133sec.EnvNoHWSEC, "1")
	var opened bool
	initZXSecWithOpener(func() (zxsecBackend, error) { opened = true; return newMockSecTable(256, 1), nil })
	t.Cleanup(func() { initZXSecWithOpener(nil); resetZXSecStats() })
	if opened || zx279133sec.NewAESGCMHook != nil || zx279133sec.UpgradeTLSConnHook != nil {
		t.Fatal("MIHOMO_NO_HW_SEC=1 must keep every hardware hook unset")
	}
	snap := Telemetry().(zxsecFullTelemetry)
	if snap.Enabled || !snap.DisabledByEnv {
		t.Fatalf("telemetry: %+v", snap)
	}
}

func TestMirrorEnv(t *testing.T) {
	t.Setenv(EnvNoHWSEC, "1")
	t.Setenv(zx279133sec.EnvNoHWSEC, "") // registers restore on cleanup
	if err := os.Unsetenv(zx279133sec.EnvNoHWSEC); err != nil {
		t.Fatal(err)
	}
	mirrorEnv()
	if !zx279133sec.DisabledByEnv() {
		t.Fatalf("%s=1 must disable SEC via %s", EnvNoHWSEC, zx279133sec.EnvNoHWSEC)
	}
}

func TestAESPriorityLists(t *testing.T) {
	orig := append([]uint16(nil), stdlibTLS13NoAES...)
	table := newMockSecTable(256, 1)
	installMockBackend(t, table)
	if stdlibTLS13NoAES[0] != tls.TLS_AES_128_GCM_SHA256 {
		t.Fatalf("TLS 1.3 NoAES list not AES-first with SEC: %x", stdlibTLS13NoAES)
	}
	for _, p := range tls12PreferencePairs {
		if (*p.noAES)[0] != (*p.aes)[0] {
			t.Fatalf("TLS 1.2 NoAES order not switched to AES order")
		}
	}
	initZXSecWithOpener(nil)
	if !equalU16(stdlibTLS13NoAES, orig) {
		t.Fatalf("TLS 1.3 NoAES list not restored: %x vs %x", stdlibTLS13NoAES, orig)
	}
}

func equalU16(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestTelemetryJSONShape(t *testing.T) {
	table := newMockSecTable(256, 1)
	installMockBackend(t, table)
	raw, err := json.Marshal(Telemetry())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"enabled", "disabled_by_env", "aes_priority_preferred", "ktls_available", "device", "sessions", "tls", "dataplane"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("missing top-level key %q in %s", k, raw)
		}
	}
	var dev map[string]any
	_ = json.Unmarshal(m["device"], &dev)
	for _, k := range []string{"path", "abi_version", "queue_id", "queue_mode", "arena_kib", "slot_kib", "slots", "max_sessions", "min_hw_bytes", "alg_mask", "algorithms"} {
		if _, ok := dev[k]; !ok {
			t.Fatalf("missing device key %q", k)
		}
	}
	var dp map[string]any
	_ = json.Unmarshal(m["dataplane"], &dp)
	if _, ok := dp["batch"]; !ok {
		t.Fatalf("dataplane.batch missing: %s", m["dataplane"])
	}
}

func TestVisionStyleEarlyRelease(t *testing.T) {
	table := newMockSecTable(256, 1)
	installMockBackend(t, table)
	payload := bytes.Repeat([]byte("v"), 2048)
	client, server := tlsEcho(t, tls.VersionTLS13, nil, payload)
	if table.activeCount() != 4 {
		t.Fatalf("want 4 sessions, got %d", table.activeCount())
	}
	// sing-vmess Vision passes tls.Conn.NetConn() (our in-place wrapper).
	if !ReleaseTLSSession(client.NetConn(), zx279133sec.KTLSTX) {
		t.Fatal("TX release failed")
	}
	if !ReleaseTLSSession(client, zx279133sec.KTLSRX) {
		t.Fatal("RX release via outer conn failed")
	}
	if table.activeCount() != 2 {
		t.Fatalf("want 2 sessions after early release, got %d", table.activeCount())
	}
	if st := currentZXSecTLSStats(); st.VisionDirectTXReleases != 1 || st.VisionDirectRXReleases != 1 {
		t.Fatalf("vision release telemetry: %+v", st)
	}
	closeTLSPair(client, server)
	if table.activeCount() != 0 {
		t.Fatalf("leak: %d", table.activeCount())
	}
}

func TestHWSessionReleaseConnUnwrap(t *testing.T) {
	var tcpConn net.TCPConn
	w := &hwSessionReleaseConn{Conn: &tcpConn}
	if N.UnwrapReader(w) != &tcpConn || N.UnwrapWriter(w) != &tcpConn {
		t.Fatal("hwSessionReleaseConn must unwrap to the raw *net.TCPConn for splice(2)")
	}
}

func TestENOSPCFallsBackToSoftware(t *testing.T) {
	table := newMockSecTable(2, 1) // only one TLS conn's worth of sessions
	installMockBackend(t, table)
	c1, s1 := tlsEcho(t, tls.VersionTLS13, nil, bytes.Repeat([]byte{7}, 1024))
	c2, s2 := tlsEcho(t, tls.VersionTLS13, nil, bytes.Repeat([]byte{8}, 1024))
	st := currentZXSecTLSStats()
	if st.UpgradeOKGCM != 1 || st.SkipENOSPC == 0 {
		t.Fatalf("expected one HW upgrade then ENOSPC software fallback: %+v", st)
	}
	closeTLSPair(c1, s1)
	closeTLSPair(c2, s2)
	if table.activeCount() != 0 {
		t.Fatalf("leak: %d", table.activeCount())
	}
}
