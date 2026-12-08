package zxsec

import (
	"testing"

	"zte/zx279133sec"
)

func TestQUICCounterResetHook(t *testing.T) {
	old := zx279133sec.QUICResetTelemetryHook
	defer func() { zx279133sec.QUICResetTelemetryHook = old }()
	called := false
	zx279133sec.QUICResetTelemetryHook = func() { called = true }
	active := zxsecActiveSessions.Load()
	resetZXSecCounters()
	if !called || zxsecActiveSessions.Load() != active {
		t.Fatal("QUIC reset hook not called or active sessions changed")
	}
}
