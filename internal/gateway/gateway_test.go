package gateway

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCallRedactsToken(t *testing.T) {
	token := "real-token-abc"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("upstream did not receive injected token")
		}
		fmt.Fprint(w, "leaked: "+token)
	}))
	defer up.Close()
	status, body, err := Call(up.Client(), "GET", up.URL, token, "oa_cred_demo_xxx")
	if err != nil || status != 200 {
		t.Fatalf("call: %v %d", err, status)
	}
	if string(body) != "leaked: oa_cred_demo_xxx" {
		t.Fatalf("response was not redacted: %q", string(body))
	}
}
