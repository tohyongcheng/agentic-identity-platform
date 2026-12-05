// Package adapters — Docker adapter (v0.5).
//
// DockerAdapter is the first adapter in this repo that makes REAL
// sandbox API calls: it talks to the Docker Engine API over the local
// unix socket and creates a real container per session, with no
// network access by default (HostConfig.NetworkMode "none"), and
// destroys it on session end. It is the live-adapter reference
// implementation for the conformance suite (see internal/conformance):
// the same lifecycle flow must behave identically on every adapter.
//
// Configuration (env only, never logged):
//
//	AIP_DOCKER_SOCKET  — Engine socket, default /var/run/docker.sock
//	AIP_DOCKER_IMAGE   — image per session, default alpine:3.20
//	AIP_DOCKER_NETWORK — NetworkMode, default "none" (no egress at all;
//	                     set to a named network only if the operator
//	                     routes that network through the egress proxy)
//	AIP_DOCKER_CMD     — command run in the container, default "sleep 3600"
//
// Without a reachable Engine socket every method returns a clear
// "not configured" error, like the other adapters. If the image is
// not present locally, Create pulls it once (POST /images/create)
// and retries; the pull is from the operator's configured registry.
//
// Security notes: the container runs as the default image user with
// no network, no privileged flag, no host mounts, and a read-only
// root filesystem is NOT set (some agents need a writable /tmp; set
// AIP_DOCKER_READONLY=true to enforce it). The placeholder is written
// into /run/aip/<name> via the archive API — the agent inside the
// container sees the placeholder, never the real secret.
package adapters

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

const defaultDockerSocket = "/var/run/docker.sock"
const defaultDockerImage = "alpine:3.20"

// DockerAdapter implements Adapter against the local Docker Engine.
type DockerAdapter struct {
	SocketPath  string
	Image       string
	NetworkMode string
	Command     []string
	ReadOnly    bool
	client      *http.Client
	now         func() time.Time // injectable for tests
}

func dockerHTTPClient(socketPath string) *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				d := &net.Dialer{Timeout: 5 * time.Second}
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

// NewDockerAdapter builds a DockerAdapter with explicit settings.
// NewDockerFromEnv is the environment-based constructor.
func NewDockerAdapter(socketPath, image, networkMode string) *DockerAdapter {
	if image == "" {
		image = defaultDockerImage
	}
	if networkMode == "" {
		networkMode = "none"
	}
	return &DockerAdapter{
		SocketPath:  socketPath,
		Image:       image,
		NetworkMode: networkMode,
		Command:     []string{"sleep", "3600"},
		client:      dockerHTTPClient(socketPath),
		now:         time.Now,
	}
}

// NewDockerFromEnv builds a DockerAdapter from the environment.
func NewDockerFromEnv() *DockerAdapter {
	socket := os.Getenv("AIP_DOCKER_SOCKET")
	if socket == "" {
		socket = defaultDockerSocket
	}
	image := os.Getenv("AIP_DOCKER_IMAGE")
	if image == "" {
		image = defaultDockerImage
	}
	network := os.Getenv("AIP_DOCKER_NETWORK")
	if network == "" {
		network = "none"
	}
	cmd := []string{"sleep", "3600"}
	if c := os.Getenv("AIP_DOCKER_CMD"); c != "" {
		cmd = strings.Fields(c)
	}
	return &DockerAdapter{
		SocketPath:  socket,
		Image:       image,
		NetworkMode: network,
		Command:     cmd,
		ReadOnly:    os.Getenv("AIP_DOCKER_READONLY") == "true",
		client:      dockerHTTPClient(socket),
		now:         time.Now,
	}
}

func (a *DockerAdapter) Name() string { return "docker" }

func (a *DockerAdapter) Profile() CapabilityProfile {
	return CapabilityProfile{Runtime: "docker", Isolation: "Linux container per session (namespaces + cgroups; no microVM)",
		EgressControl: "NetworkMode " + a.NetworkMode + " by default (none = no egress at all); set AIP_DOCKER_NETWORK only to a network routed through the egress proxy",
		Attestation:   "weak (container metadata; no SVID attestation unless the workload is attested separately)",
		Injection:     "placeholder file /run/aip/<name> via the archive API",
		BypassRisk:    "container escape is out of scope for this adapter — run on a hardened host; a privileged container is never created"}
}

// configured reports whether the Engine socket is reachable.
func (a *DockerAdapter) configured() error {
	if _, err := os.Stat(a.SocketPath); err != nil {
		return fmt.Errorf("docker adapter not configured: no Engine socket at %s (set AIP_DOCKER_SOCKET; see docs/adapters/docker.md)", a.SocketPath)
	}
	return nil
}

// do performs one Engine API call. path is the API path; body, if
// non-nil, is JSON-encoded. A non-2xx response is an error carrying
// the status and a short body snippet (never a secret).
func (a *DockerAdapter) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("docker engine %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, b, fmt.Errorf("docker engine %s %s: status %d: %s", method, path, resp.StatusCode, truncate(string(b), 200))
	}
	return resp.StatusCode, b, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

type dockerCreateRequest struct {
	Image      string            `json:"Image"`
	Cmd        []string          `json:"Cmd,omitempty"`
	Env        []string          `json:"Env,omitempty"`
	Labels     map[string]string `json:"Labels,omitempty"`
	HostConfig dockerHostConfig  `json:"HostConfig"`
}

type dockerHostConfig struct {
	NetworkMode    string `json:"NetworkMode"`
	ReadonlyRootfs bool   `json:"ReadonlyRootfs,omitempty"`
	AutoRemove     bool   `json:"AutoRemove,omitempty"`
}

// Create starts a real container for the session and returns its ID.
// If the image is not present locally it is pulled once and creation
// is retried; any other failure is returned, never faked.
func (a *DockerAdapter) Create(sessionID, tenantID, image string) (string, error) {
	if err := a.configured(); err != nil {
		return "", err
	}
	img := a.Image
	if image != "" {
		img = image
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	req := dockerCreateRequest{
		Image: img,
		Cmd:   a.Command,
		Labels: map[string]string{
			"aip.session": sessionID,
			"aip.tenant":  tenantID,
			"aip.adapter": "docker",
		},
		HostConfig: dockerHostConfig{NetworkMode: a.NetworkMode, ReadonlyRootfs: a.ReadOnly},
	}
	_, b, err := a.do(ctx, "POST", "/v1.44/containers/create?name=aip-"+sessionID, req)
	if err != nil {
		// Image missing locally: pull once, then retry the create.
		if strings.Contains(err.Error(), "status 404") {
			if perr := a.pullImage(ctx, img); perr != nil {
				return "", fmt.Errorf("docker create %s: image %s not present and pull failed: %w", sessionID, img, perr)
			}
			_, b, err = a.do(ctx, "POST", "/v1.44/containers/create?name=aip-"+sessionID, req)
			if err != nil {
				return "", fmt.Errorf("docker create %s: %w", sessionID, err)
			}
		} else {
			return "", fmt.Errorf("docker create %s: %w", sessionID, err)
		}
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(b, &created); err != nil || created.ID == "" {
		return "", fmt.Errorf("docker create %s: unexpected response %q", sessionID, truncate(string(b), 200))
	}
	if _, _, err := a.do(ctx, "POST", "/v1.44/containers/"+created.ID+"/start", nil); err != nil {
		// Best-effort cleanup of a container that never started.
		_, _, _ = a.do(context.Background(), "DELETE", "/v1.44/containers/"+created.ID+"?force=true", nil)
		return "", fmt.Errorf("docker start %s: %w", sessionID, err)
	}
	return created.ID, nil
}

// pullImage pulls img from the operator's configured registry.
// The Engine streams progress JSON; it is drained, not parsed.
func (a *DockerAdapter) pullImage(ctx context.Context, img string) error {
	_, _, err := a.do(ctx, "POST", "/v1.44/images/create?fromImage="+img, nil)
	return err
}

// Destroy force-removes the container. Removing an already-gone
// container is not an error.
func (a *DockerAdapter) Destroy(sessionID string) error {
	if err := a.configured(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _, err := a.do(ctx, "DELETE", "/v1.44/containers/aip-"+sessionID+"?force=true", nil)
	if err != nil && strings.Contains(err.Error(), "status 404") {
		return nil
	}
	return err
}

// Attest returns the container's live state (status, image, network).
func (a *DockerAdapter) Attest(sessionID string) (string, error) {
	if err := a.configured(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, b, err := a.do(ctx, "GET", "/v1.44/containers/aip-"+sessionID+"/json", nil)
	if err != nil {
		return "", err
	}
	var insp struct {
		State struct {
			Status  string `json:"Status"`
			Running bool   `json:"Running"`
		} `json:"State"`
		Config struct {
			Image string `json:"Image"`
		} `json:"Config"`
		NetworkSettings struct {
			Networks map[string]struct {
				NetworkID string `json:"NetworkID"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if err := json.Unmarshal(b, &insp); err != nil {
		return "", fmt.Errorf("docker attest %s: %w", sessionID, err)
	}
	nets := make([]string, 0, len(insp.NetworkSettings.Networks))
	for n := range insp.NetworkSettings.Networks {
		nets = append(nets, n)
	}
	return fmt.Sprintf("docker: container aip-%s status=%s running=%v image=%s networks=%v",
		sessionID, insp.State.Status, insp.State.Running, insp.Config.Image, nets), nil
}

// InjectPlaceholder writes the placeholder into /run/aip/<name> in
// the container via the archive API. The tar is extracted at / and
// carries the run/aip directory entries, because the archive API
// requires the target path to exist. The real secret is never sent.
func (a *DockerAdapter) InjectPlaceholder(sessionID, name, placeholder string) error {
	if err := a.configured(); err != nil {
		return err
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, dir := range []string{"run/", "run/aip/"} {
		if err := tw.WriteHeader(&tar.Header{Name: dir, Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
			return err
		}
	}
	if err := tw.WriteHeader(&tar.Header{Name: "run/aip/" + name, Mode: 0o600, Size: int64(len(placeholder))}); err != nil {
		return err
	}
	if _, err := tw.Write([]byte(placeholder)); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "PUT", "http://localhost/v1.44/containers/aip-"+sessionID+"/archive?path=/", &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-tar")
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("docker inject %s: %w", sessionID, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("docker inject %s: status %d: %s", sessionID, resp.StatusCode, truncate(string(b), 200))
	}
	return nil
}

// ReadFile returns the content of /run/aip/<name> in the container.
// It is used by the conformance suite (internal/conformance) to prove
// the placeholder — and never the real secret — is what the sandbox
// holds. It is not part of the Adapter interface.
func (a *DockerAdapter) ReadFile(sessionID, name string) (string, error) {
	if err := a.configured(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, b, err := a.do(ctx, "GET", "/v1.44/containers/aip-"+sessionID+"/archive?path=/run/aip/"+name, nil)
	if err != nil {
		return "", err
	}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		if hdr.Name == name || strings.HasSuffix(hdr.Name, "/"+name) {
			content, err := io.ReadAll(tr)
			return string(content), err
		}
	}
	return "", fmt.Errorf("docker read %s: file %s not found in container archive", sessionID, name)
}

// RouteEgress returns "" — with NetworkMode "none" the container has
// no egress at all, so there is no proxy URL to return. If the
// operator set AIP_DOCKER_NETWORK to a proxied network, that network
// is the egress path and policy must still narrow grants.
func (a *DockerAdapter) RouteEgress(sessionID string) (string, error) {
	if err := a.configured(); err != nil {
		return "", err
	}
	return "", nil
}

// Observe returns the container's live metadata lines.
func (a *DockerAdapter) Observe(sessionID string) ([]string, error) {
	att, err := a.Attest(sessionID)
	if err != nil {
		return nil, err
	}
	return []string{att}, nil
}

// Ping checks the Engine is reachable. Used by the live tests.
func (a *DockerAdapter) Ping(ctx context.Context) error {
	if err := a.configured(); err != nil {
		return err
	}
	_, _, err := a.do(ctx, "GET", "/_ping", nil)
	return err
}

// Ensure DockerAdapter implements Adapter at compile time.
var _ Adapter = (*DockerAdapter)(nil)
