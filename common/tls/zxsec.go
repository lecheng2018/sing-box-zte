package tls

import (
	"github.com/sagernet/sing-box/common/zxsec"
)

// zxsecUpgrade hands a completed TLS connection to the ZTE ZX279133 SEC engine,
// which swaps the record-layer AES-GCM / AES-CBC ciphers for hardware-backed
// ones in place (the conn value is unchanged). It is a no-op when the SEC device
// is absent or disabled, for non crypto/tls / uTLS stacks (Apple, Windows), and
// for kTLS configs, where the kernel owns the record layer.
func zxsecUpgrade(conn Conn, config any) Conn {
	if conn == nil {
		return conn
	}
	switch config.(type) {
	case *KTLSClientConfig, *KTlSServerConfig:
		return conn
	}
	zxsec.UpgradeTLSConn(conn)
	return conn
}
