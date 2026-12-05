package conformance

// Fake Docker Engine API over a unix socket, for conformance runs
// against the real DockerAdapter code without a live engine.
// (The live-engine run is TestConformanceLiveDocker; in this VM
// container start is blocked by the sandbox, so the fake run is
// the one that exercises the adapter's full lifecycle.)

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/adapters"
)

type fakeEngine struct {
	created  map[string]bool
	archives map[string]map[string]string
}

func newFakeEngine(t *testing.T) (string, *fakeEngine) {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeEngine{created: map[string]bool{}, archives: map[string]map[string]string{}}
	srv := &http.Server{Handler: http.HandlerFunc(f.handle)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return sock, f
}

func (f *fakeEngine) handle(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case r.Method == "GET" && p == "/_ping":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	case r.Method == "POST" && p == "/v1.44/containers/create":
		name := strings.TrimPrefix(r.URL.Query().Get("name"), "aip-")
		f.created[name] = true
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "cid-" + name})
	case r.Method == "POST" && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == "DELETE" && strings.HasPrefix(p, "/v1.44/containers/"):
		name := strings.TrimPrefix(strings.TrimPrefix(p, "/v1.44/containers/"), "aip-")
		if !f.created[name] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		delete(f.created, name)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == "GET" && strings.HasSuffix(p, "/json"):
		name := strings.TrimSuffix(strings.TrimPrefix(p, "/v1.44/containers/"), "/json")
		name = strings.TrimPrefix(name, "aip-")
		if !f.created[name] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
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

// TestConformanceDockerFakeEngine runs the full conformance suite
// and the local-vs-docker portability check against the real
// DockerAdapter code backed by the fake Engine API above. This is
// the run that exercises the adapter's complete lifecycle in this
// VM, where live container start is blocked (see TestDockerLive).
func TestConformanceDockerFakeEngine(t *testing.T) {
	sock, _ := newFakeEngine(t)
	d := adapters.NewDockerAdapter(sock, "alpine:3.20", "none")
	assertAllPass(t, RunAll(d))
	local := adapters.NewLocalAdapter(t.TempDir())
	r := CheckPortability(local, d)
	if !r.Passed {
		t.Fatalf("portability local vs docker (fake engine) failed: %s", r.Detail)
	}
}
