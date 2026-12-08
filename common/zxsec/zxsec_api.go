// Package zxsec wires the ZTE ZX279133 BTTL SEC hardware crypto engine
// (third_party/go-zx279133-sec, ported from mihomo-zte) into sing-box.
//
// Everything here degrades to pure software crypto when /dev/zx279133-sec is
// absent, so the same binary runs on any Linux/arm64 (or other) host.
package zxsec

import (
	"net"
	"os"
	"strings"

	"github.com/sagernet/sing/common/logger"

	"zte/zx279133sec"
)

const (
	// EnvNoHWSEC is the sing-box spelling of zx279133sec.EnvNoHWSEC (MIHOMO_NO_HW_SEC).
	EnvNoHWSEC = "SING_BOX_NO_HW_SEC"
	// EnvNoHWSECBatch is the sing-box spelling of zx279133sec.EnvNoHWSECBatch.
	EnvNoHWSECBatch = "SING_BOX_NO_HW_SEC_BATCH"
)

// Mirror the sing-box env switches onto the SDK's MIHOMO_* names. This runs as a
// package-level var initializer, i.e. before this package's init() opens the device.
var _ = mirrorEnv()

func mirrorEnv() bool {
	for from, to := range map[string]string{
		EnvNoHWSEC:      zx279133sec.EnvNoHWSEC,
		EnvNoHWSECBatch: zx279133sec.EnvNoHWSECBatch,
	} {
		if v, ok := os.LookupEnv(from); ok && strings.TrimSpace(v) != "" {
			if _, set := os.LookupEnv(to); !set {
				_ = os.Setenv(to, v)
			}
		}
	}
	return true
}

// UpgradeTLSConn upgrades a handshaked crypto/tls, uTLS or REALITY connection to
// hardware AES-GCM / AES-CBC in place (no-op when SEC is unavailable).
// The returned conn is always the value that was passed in.
func UpgradeTLSConn(conn net.Conn) net.Conn {
	return zx279133sec.UpgradeTLSConn(conn)
}

// ReleaseTLSSession releases the hardware TLS session of one direction early
// (e.g. VLESS XTLS-Vision switching to raw splice). dir 0 releases both.
func ReleaseTLSSession(conn net.Conn, dir zx279133sec.KTLSDir) bool {
	return zx279133sec.ReleaseTLSSession(conn, dir)
}

// Telemetry returns the /zxsec JSON snapshot (same shape as mihomo-zte).
func Telemetry() any {
	return zx279133sec.GetTelemetrySnapshot()
}

// ResetTelemetry zeroes cumulative counters (POST /zxsec/reset).
func ResetTelemetry() {
	zx279133sec.ResetAllTelemetry()
}

// NotifyTun reports TUN state (forwards the TUN device name to the ZTE NPU when present).
func NotifyTun(enabled bool, device string) {
	zx279133sec.NotifyApplyConfig(enabled, device)
}

// Enabled reports whether hardware offload is currently active.
func Enabled() bool {
	return !zx279133sec.DisabledByEnv() && !zxsecDisabled.Load() && zxsecGetBackend() != nil
}

// LogStatus prints a one-line offload status with the box logger.
func LogStatus(l logger.Logger) {
	if l == nil {
		return
	}
	if msg, ok := initStatus.Load().(string); ok && msg != "" {
		l.Debug(msg)
	}
	switch {
	case zx279133sec.DisabledByEnv():
		l.Info("zxsec: hardware SEC disabled by ", EnvNoHWSEC, "/", zx279133sec.EnvNoHWSEC, ", using software crypto")
	case Enabled():
		info := zxsecGetBackend().Info()
		l.Info("zxsec: hardware SEC enabled: ", zx279133sec.DevPath, " queue=PD", info.QueueID,
			" max_sessions=", info.MaxSessions, " algs=", strings.Join(zx279133sec.SupportedAlgNames(info.AlgMask), ","))
	default:
		l.Debug("zxsec: ", zx279133sec.DevPath, " not present, using software crypto")
	}
}
