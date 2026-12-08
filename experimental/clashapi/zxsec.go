package clashapi

import (
	"net/http"

	"github.com/sagernet/sing-box/common/zxsec"

	"github.com/go-chi/render"
)

// getZXSecTelemetry serves GET /zxsec: ZTE ZX279133 SEC hardware offload state and
// counters, in the same JSON shape as mihomo-zte's /zxsec endpoint.
func getZXSecTelemetry(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, zxsec.Telemetry())
}

// resetZXSecTelemetry serves POST /zxsec/reset: zeroes cumulative counters
// (the live active_sessions gauge is kept) and returns the fresh snapshot.
func resetZXSecTelemetry(w http.ResponseWriter, r *http.Request) {
	zxsec.ResetTelemetry()
	render.JSON(w, r, zxsec.Telemetry())
}
