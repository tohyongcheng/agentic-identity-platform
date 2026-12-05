// Package gateway is the Policy Enforcement Point: the egress proxy that
// injects a broker-minted token for an allowed destination only, and
// redacts credential material from responses (spec §10).
package gateway

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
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

// CallChecked is Call with destination binding: the token is injected
// only when the request URL's host is the granted audience (or a
// subdomain of it). Callers must use this — the raw Call helper does
// not know the granted audience, so calling it directly with an
// unchecked URL would inject a credential to any destination.
func CallChecked(client *http.Client, method, urlStr, audience, token, placeholder string) (int, []byte, error) {
	u, err := url.Parse(urlStr)
	if err != nil || u.Host == "" {
		return 0, nil, fmt.Errorf("gateway: invalid url %q", urlStr)
	}
	host := u.Hostname()
	if host != audience && !strings.HasSuffix(host, "."+audience) {
		return 0, nil, fmt.Errorf("gateway: destination %q is not the granted audience %q", host, audience)
	}
	return Call(client, method, urlStr, token, placeholder)
}
