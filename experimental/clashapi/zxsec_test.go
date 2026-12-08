package clashapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestZXSecEndpoints(t *testing.T) {
	r := chi.NewRouter()
	r.Get("/zxsec", getZXSecTelemetry)
	r.Post("/zxsec/reset", resetZXSecTelemetry)
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/zxsec", nil),
		httptest.NewRequest(http.MethodPost, "/zxsec/reset", nil),
	} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: status %d", req.Method, req.URL.Path, rec.Code)
		}
		var body map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid JSON: %v: %s", err, rec.Body.String())
		}
		for _, k := range []string{"enabled", "disabled_by_env", "aes_priority_preferred", "ktls_available", "sessions", "tls", "dataplane"} {
			if _, ok := body[k]; !ok {
				t.Fatalf("missing %q in %s", k, rec.Body.String())
			}
		}
		if string(body["enabled"]) != "false" {
			t.Fatalf("no SEC device in CI, enabled must be false: %s", rec.Body.String())
		}
	}
}
