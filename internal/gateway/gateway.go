// Package gateway is the Policy Enforcement Point: the egress proxy that
// injects a broker-minted token for an allowed destination only, and
// redacts credential material from responses (spec §10).
package gateway

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/observability"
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
	return CallContext(context.Background(), nil, client, method, url, token, placeholder)
}

// CallContext is Call with a context (for tracing) and an optional
// observability provider (nil = no-op). The token is never recorded
// in a span, metric or log — only the destination host and status.
func CallContext(ctx context.Context, obs *observability.Provider, client *http.Client, method, url, token, placeholder string) (int, []byte, error) {
	start := time.Now()
	ctx, span := obs.Start(ctx, "gateway", "gateway.call",
		observability.Attr("http.method", method), observability.Attr("http.url_host", hostOf(url)))
	defer span.End()
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		obs.RecordError(ctx, span, "gateway", "call", err)
		return 0, nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		obs.RecordError(ctx, span, "gateway", "call", err)
		obs.RecordGateway(ctx, "error", time.Since(start))
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		obs.RecordError(ctx, span, "gateway", "call", err)
		obs.RecordGateway(ctx, "error", time.Since(start))
		return resp.StatusCode, nil, err
	}
	obs.RecordGateway(ctx, "allow", time.Since(start))
	return resp.StatusCode, []byte(Redact(string(b), token, placeholder)), nil
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// CallChecked is Call with destination binding: the token is injected
// only when the request URL's host is the granted audience (or a
// subdomain of it). Callers must use this — the raw Call helper does
// not know the granted audience, so calling it directly with an
// unchecked URL would inject a credential to any destination.
func CallChecked(client *http.Client, method, urlStr, audience, token, placeholder string) (int, []byte, error) {
	return CallCheckedContext(context.Background(), nil, client, method, urlStr, audience, token, placeholder)
}

// CallCheckedContext is CallChecked with tracing. Callers must use
// this — the raw Call helper does not know the granted audience, so
// calling it directly with an unchecked URL would inject a credential
// to any destination.
func CallCheckedContext(ctx context.Context, obs *observability.Provider, client *http.Client, method, urlStr, audience, token, placeholder string) (int, []byte, error) {
	u, err := url.Parse(urlStr)
	if err != nil || u.Host == "" {
		return 0, nil, fmt.Errorf("gateway: invalid url %q", urlStr)
	}
	host := u.Hostname()
	if host != audience && !strings.HasSuffix(host, "."+audience) {
		return 0, nil, fmt.Errorf("gateway: destination %q is not the granted audience %q", host, audience)
	}
	return CallContext(ctx, obs, client, method, urlStr, token, placeholder)
}
