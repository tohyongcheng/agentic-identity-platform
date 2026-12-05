package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/observability"
)

// TestCallCheckedContextTraced: a gateway call records a gateway.call
// span with the destination host — and never the token.
func TestCallCheckedContextTraced(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer SECRET_TOKEN" {
			t.Error("token not injected upstream")
		}
		_, _ = w.Write([]byte("echo SECRET_TOKEN here"))
	}))
	defer srv.Close()
	obs, rec, _ := observability.NewInMemoryProvider()
	defer obs.Shutdown(context.Background())
	// httptest host is the audience for this test (hostname only,
	// no port — CallChecked matches host against audience).
	u, _ := url.Parse(srv.URL)
	host := u.Hostname()
	status, body, err := CallCheckedContext(context.Background(), obs, srv.Client(), "GET", srv.URL+"/x", host, "SECRET_TOKEN", "oa_cred_demo_xxx")
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if status != 200 || string(body) != "echo oa_cred_demo_xxx here" {
		t.Fatalf("status=%d body=%q", status, body)
	}
	spans := rec.Ended()
	if len(spans) != 1 || spans[0].Name() != "gateway.call" {
		t.Fatalf("expected 1 gateway.call span, got %v", spans)
	}
	for _, a := range spans[0].Attributes() {
		if strings.Contains(a.Value.AsString(), "SECRET_TOKEN") {
			t.Errorf("span leaked token in %v", a.Key)
		}
	}
}
