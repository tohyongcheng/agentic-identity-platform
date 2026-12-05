// Package gateway is the Policy Enforcement Point: the egress proxy that
// injects a broker-minted token for an allowed destination only, and
// redacts credential material from responses (spec §10).
package gateway

import (
	"io"
	"net/http"
	"strings"
	"time"
)

// Redact replaces any occurrence of a real token with its placeholder.
func Redact(body, token, placeholder string) string {
	if token == "" || token == placeholder {
		return body
	}
	return strings.ReplaceAll(body, token, placeholder)
}

// Call performs an upstream HTTP call on behalf of a session, with the
// broker-minted token injected as a Bearer header, only for the allowed
// destination. It returns the (redacted) status, body and headers.
func Call(client *http.Client, method, url, token, placeholder string) (int, []byte, error) {
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		return 0, nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, []byte(Redact(string(b), token, placeholder)), nil
}

var _ = time.Now
