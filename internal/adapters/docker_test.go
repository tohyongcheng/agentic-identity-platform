package adapters

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeEngine is a minimal Docker Engine API server over a unix socket.
type fakeEngine struct {
	t            *testing.T
	created      map[string]map[string]any
	archives     map[string]map[string]string // container -> name -> content
	pulled       []string
	inspectAfter map[string]int // container -> status code for inspect
}

func newFakeEngine(t *testing.T) (*fakeEngine, string) {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeEngine{t: t, created: map[string]map[string]any{}, archives: map[string]map[string]string{}}
	srv := &http.Server{Handler: http.HandlerFunc(f.handle)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return f, sock
}

func (f *fakeEngine) handle(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case r.Method == "GET" && p == "/_ping":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	case r.Method == "POST" && p == "/v1.44/containers/create":
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		img, _ := req["Image"].(string)
		if img == "missing:latest" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"No such image: missing:latest"}`))
			return
		}
		name := strings.TrimPrefix(r.URL.Query().Get("name"), "aip-")
		f.created[name] = req
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "cid-" + name})
	case r.Method == "POST" && p == "/v1.44/images/create":
		f.pulled = append(f.pulled, r.URL.Query().Get("fromImage"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"Pulling"}`))
	case r.Method == "POST" && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == "DELETE" && strings.HasPrefix(p, "/v1.44/containers/"):
		name := strings.TrimPrefix(strings.TrimPrefix(p, "/v1.44/containers/"), "aip-")
		if _, ok := f.created[name]; !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"No such container"}`))
			return
		}
		delete(f.created, name)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == "GET" && strings.HasSuffix(p, "/json"):
		name := strings.TrimSuffix(strings.TrimPrefix(p, "/v1.44/containers/"), "/json")
		name = strings.TrimPrefix(name, "aip-")
		if _, ok := f.created[name]; !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"No such container"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"State":{"Status":"running","Running":true},"Config":{"Image":"alpine:3.20"},"NetworkSettings":{"Networks":{"none":{}}}}`))
	case r.Method == "PUT" && strings.HasSuffix(p, "/archive"):
		name := strings.TrimSuffix(strings.TrimPrefix(p, "/v1.44/containers/"), "/archive")
		name = strings.TrimPrefix(name, "aip-")
		tr := tar.NewReader(r.Body)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				break
			}
			b, _ := io.ReadAll(tr)
			if f.archives[name] == nil {
				f.archives[name] = map[string]string{}
			}
			f.archives[name][filepath.Base(hdr.Name)] = string(b)
		}
		w.WriteHeader(http.StatusOK)
	case r.Method == "GET" && strings.HasSuffix(p, "/archive"):
		name := strings.TrimSuffix(strings.TrimPrefix(p, "/v1.44/containers/"), "/archive")
		name = strings.TrimPrefix(name, "aip-")
		file := filepath.Base(r.URL.Query().Get("path"))
		content, ok := f.archives[name][file]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		_ = tw.WriteHeader(&tar.Header{Name: file, Mode: 0o600, Size: int64(len(content))})
		_, _ = tw.Write([]byte(content))
		_ = tw.Close()
		w.Header().Set("Content-Type", "application/x-tar")
		_, _ = w.Write(buf.Bytes())
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newTestDockerAdapter(sock string) *DockerAdapter {
	a := &DockerAdapter{
		SocketPath:  sock,
		Image:       "alpine:3.20",
		NetworkMode: "none",
		Command:     []string{"sleep", "3600"},
		client:      dockerHTTPClient(sock),
		now:         time.Now,
	}
	return a
}

func TestDockerCreateStartAttestDestroy(t *testing.T) {
	_, sock := newFakeEngine(t)
	a := newTestDockerAdapter(sock)

	id, err := a.Create("sess-1", "tenant-1", "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if id != "cid-sess-1" {
		t.Fatalf("unexpected id %q", id)
	}
	att, err := a.Attest("sess-1")
	if err != nil {
		t.Fatalf("attest: %v", err)
	}
	if !strings.Contains(att, "status=running") || !strings.Contains(att, "alpine:3.20") {
		t.Fatalf("unexpected attest %q", att)
	}
	if err := a.Destroy("sess-1"); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if _, err := a.Attest("sess-1"); err == nil {
		t.Fatal("destroyed container still attests")
	}
	// Destroy of an already-gone container is not an error.
	if err := a.Destroy("sess-1"); err != nil {
		t.Fatalf("second destroy: %v", err)
	}
}

func TestDockerCreatePullsMissingImage(t *testing.T) {
	f, sock := newFakeEngine(t)
	a := newTestDockerAdapter(sock)
	a.Image = "missing:latest"
	// First create 404s; the fake pull endpoint always succeeds, but
	// the retry still 404s because the fake only knows "missing" as
	// absent — so expect the pull attempt to be recorded and an error.
	_, err := a.Create("sess-2", "tenant-1", "")
	if err == nil {
		t.Fatal("expected create to fail for an image the fake never serves")
	}
	if len(f.pulled) == 0 {
		t.Fatal("missing image was not pulled before retry")
	}
}

func TestDockerInjectAndReadPlaceholder(t *testing.T) {
	f, sock := newFakeEngine(t)
	a := newTestDockerAdapter(sock)
	if _, err := a.Create("sess-3", "tenant-1", ""); err != nil {
		t.Fatalf("create: %v", err)
	}
	defer a.Destroy("sess-3")
	if err := a.InjectPlaceholder("sess-3", "GITHUB_TOKEN", "aip-placeholder://github/x"); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if got := f.archives["sess-3"]["GITHUB_TOKEN"]; got != "aip-placeholder://github/x" {
		t.Fatalf("archive content %q", got)
	}
	got, err := a.ReadFile("sess-3", "GITHUB_TOKEN")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got != "aip-placeholder://github/x" {
		t.Fatalf("read back %q", got)
	}
}

func TestDockerNotConfigured(t *testing.T) {
	a := &DockerAdapter{SocketPath: "/nonexistent/docker.sock", Image: "alpine:3.20", client: dockerHTTPClient("/nonexistent/docker.sock"), now: time.Now}
	if _, err := a.Create("s", "t", ""); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("expected not-configured error, got %v", err)
	}
	if err := a.Destroy("s"); err == nil {
		t.Fatal("expected destroy to fail without a socket")
	}
}

func TestDockerPing(t *testing.T) {
	_, sock := newFakeEngine(t)
	a := newTestDockerAdapter(sock)
	if err := a.Ping(context.Background()); err != nil {
		t.Fatalf("ping: %v", err)
	}
}
