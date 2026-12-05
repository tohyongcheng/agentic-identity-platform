package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// selfSignedCert writes a self-signed localhost cert/key pair to dir
// and returns their paths. Test-only: never used in production code.
func selfSignedCert(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	certOut, err := os.Create(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	certOut.Close()
	keyOut, err := os.OpenFile(keyFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(keyOut, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}); err != nil {
		t.Fatal(err)
	}
	keyOut.Close()
	return certFile, keyFile
}

func TestLoadTLSConfig(t *testing.T) {
	// Neither set: plain HTTP mode.
	cfg, err := loadTLSConfig("", "")
	if err != nil || cfg != nil {
		t.Fatalf("empty config: cfg=%v err=%v", cfg, err)
	}
	// Exactly one set: fatal configuration error.
	if _, err := loadTLSConfig("cert.pem", ""); err == nil {
		t.Fatal("cert without key accepted")
	}
	if _, err := loadTLSConfig("", "key.pem"); err == nil {
		t.Fatal("key without cert accepted")
	}
	// Missing files: error, never a half-open server.
	if _, err := loadTLSConfig("/nonexistent/cert.pem", "/nonexistent/key.pem"); err == nil {
		t.Fatal("missing cert/key accepted")
	}
	// Valid pair: loads, TLS 1.2 minimum.
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir)
	cfg, err = loadTLSConfig(certFile, keyFile)
	if err != nil {
		t.Fatalf("valid pair rejected: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion %x, want TLS 1.2", cfg.MinVersion)
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("want 1 certificate, got %d", len(cfg.Certificates))
	}
}

// TestTLSServerHandshake starts a real HTTPS server with the
// platform's loadTLSConfig output and completes a TLS handshake
// against it — the in-process TLS path end to end.
func TestTLSServerHandshake(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := selfSignedCert(t, dir)
	cfg, err := loadTLSConfig(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"ok"}`)
	})
	srv := &http.Server{Handler: mux, TLSConfig: cfg}
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Get("https://" + ln.Addr().String() + "/healthz")
	if err != nil {
		t.Fatalf("TLS GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != `{"status":"ok"}` {
		t.Fatalf("TLS response: %d %s", resp.StatusCode, body)
	}
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Fatalf("negotiated TLS version too low: %+v", resp.TLS)
	}
	// Plain HTTP to the TLS port must not get a real response: the
	// TLS server answers 400 ("client sent an HTTP request to an
	// HTTPS server") and never serves the handler over cleartext.
	plain := &http.Client{}
	presp, perr := plain.Get("http://" + ln.Addr().String() + "/healthz")
	if perr == nil {
		defer presp.Body.Close()
		pbody, _ := io.ReadAll(presp.Body)
		if presp.StatusCode != http.StatusBadRequest {
			t.Fatalf("plain HTTP got %d %s, want 400 from the TLS listener", presp.StatusCode, pbody)
		}
	}
}
