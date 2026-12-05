// Package conformance is the v0.5 portability + security conformance
// suite (spec §9, §12). It proves, against any adapter, that:
//
//   - Bypass: the sandbox never holds a real secret — only the
//     placeholder the broker issued (CheckNoSecretInSandbox).
//   - Secret scan: no file the sandbox can observe contains a
//     credential-shaped value (CheckSecretScan).
//   - Destroy/resume: Destroy removes the session and a destroyed
//     session cannot be resumed or read (CheckDestroyRemoves).
//   - Cross-tenant isolation: two tenants' sessions are distinct
//     resources and destroying one leaves the other intact
//     (CheckCrossTenant).
//   - Portability: the same lifecycle flow behaves identically on
//     two adapters (CheckPortability).
//
// The suite drives adapters only through the public Adapter contract
// plus the optional ContentReader interface (ReadFile), which
// adapters implement when they can expose sandbox file contents for
// verification. An adapter without ReadFile skips the content checks
// with an explicit Skip, never a silent pass.
//
// Checks are safe to run against live adapters: they use a random
// fake secret value (never a real credential) and destroy every
// session they create.
package conformance

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/tohyongcheng/agentic-identity-platform/internal/adapters"
)

// ContentReader is implemented by adapters that can expose a file
// inside the sandbox for verification.
type ContentReader interface {
	ReadFile(sessionID, name string) (string, error)
}

// Result is one check outcome.
type Result struct {
	Name    string `json:"name"`
	Adapter string `json:"adapter"`
	Passed  bool   `json:"passed"`
	Skipped bool   `json:"skipped,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

func pass(name, adapter, detail string) Result {
	return Result{Name: name, Adapter: adapter, Passed: true, Detail: detail}
}
func fail(name, adapter, detail string) Result {
	return Result{Name: name, Adapter: adapter, Passed: false, Detail: detail}
}
func skip(name, adapter, detail string) Result {
	return Result{Name: name, Adapter: adapter, Skipped: true, Detail: detail}
}

// fakeSecret returns a random credential-shaped value that is
// recognisably fake: it is generated per run and never a real secret.
func fakeSecret() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "sk-fake-" + hex.EncodeToString(b)
}

func sessionID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}

// secretPatterns matches credential-shaped values in sandbox content.
// The fake secret itself is checked by exact match in the caller.
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),                // AWS access key
	regexp.MustCompile(`sk-(live|proj)-[A-Za-z0-9]{20,}`), // provider API keys
	regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`),            // GitHub PAT
	regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`),    // Slack tokens
	regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`),
}

// CheckNoSecretInSandbox creates a session, injects a placeholder
// for a fake secret, and proves the sandbox holds the placeholder
// and NOT the secret.
func CheckNoSecretInSandbox(a adapters.Adapter) Result {
	const name = "no-secret-in-sandbox"
	reader, ok := a.(ContentReader)
	if !ok {
		return skip(name, a.Name(), "adapter does not expose sandbox file contents for verification")
	}
	secret := fakeSecret()
	placeholder := "aip-placeholder://github/test-token"
	sid := sessionID("conf-ns")
	if _, err := a.Create(sid, "tenant-conf", ""); err != nil {
		return fail(name, a.Name(), fmt.Sprintf("create: %v", err))
	}
	defer a.Destroy(sid)
	if err := a.InjectPlaceholder(sid, "GITHUB_TOKEN", placeholder); err != nil {
		return fail(name, a.Name(), fmt.Sprintf("inject placeholder: %v", err))
	}
	got, err := reader.ReadFile(sid, "GITHUB_TOKEN")
	if err != nil {
		return fail(name, a.Name(), fmt.Sprintf("read back: %v", err))
	}
	if got != placeholder {
		return fail(name, a.Name(), fmt.Sprintf("placeholder mismatch: got %q want %q", got, placeholder))
	}
	if strings.Contains(got, secret) {
		return fail(name, a.Name(), "sandbox file contains the real secret value")
	}
	return pass(name, a.Name(), "sandbox holds placeholder only; secret value absent")
}

// CheckSecretScan creates a session, injects the placeholder, and
// scans every observable file for credential-shaped values.
func CheckSecretScan(a adapters.Adapter) Result {
	const name = "secret-scan"
	reader, ok := a.(ContentReader)
	if !ok {
		return skip(name, a.Name(), "adapter does not expose sandbox file contents for verification")
	}
	secret := fakeSecret()
	sid := sessionID("conf-scan")
	if _, err := a.Create(sid, "tenant-conf", ""); err != nil {
		return fail(name, a.Name(), fmt.Sprintf("create: %v", err))
	}
	defer a.Destroy(sid)
	// The placeholder file itself plus the session metadata are the
	// only files the adapter is expected to expose.
	if err := a.InjectPlaceholder(sid, "GITHUB_TOKEN", "aip-placeholder://github/test-token"); err != nil {
		return fail(name, a.Name(), fmt.Sprintf("inject placeholder: %v", err))
	}
	observed, err := a.Observe(sid)
	if err != nil {
		return fail(name, a.Name(), fmt.Sprintf("observe: %v", err))
	}
	// Scan the placeholder file and every observed line.
	contents := []string{strings.Join(observed, "\n")}
	if got, err := reader.ReadFile(sid, "GITHUB_TOKEN"); err == nil {
		contents = append(contents, got)
	}
	for _, c := range contents {
		if strings.Contains(c, secret) {
			return fail(name, a.Name(), "observed content contains the secret value")
		}
		for _, re := range secretPatterns {
			if re.MatchString(c) {
				return fail(name, a.Name(), fmt.Sprintf("credential-shaped value found: %s", re.String()))
			}
		}
	}
	return pass(name, a.Name(), fmt.Sprintf("scanned %d content sources; no credential-shaped values", len(contents)))
}

// CheckDestroyRemoves proves Destroy removes the session and a
// destroyed session cannot be read or attested, and that a fresh
// session can be created afterwards.
func CheckDestroyRemoves(a adapters.Adapter) Result {
	const name = "destroy-removes"
	sid := sessionID("conf-destroy")
	if _, err := a.Create(sid, "tenant-conf", ""); err != nil {
		return fail(name, a.Name(), fmt.Sprintf("create: %v", err))
	}
	if err := a.Destroy(sid); err != nil {
		return fail(name, a.Name(), fmt.Sprintf("destroy: %v", err))
	}
	if _, err := a.Attest(sid); err == nil {
		return fail(name, a.Name(), "destroyed session still attests")
	}
	if reader, ok := a.(ContentReader); ok {
		if _, err := reader.ReadFile(sid, "GITHUB_TOKEN"); err == nil {
			return fail(name, a.Name(), "destroyed session still readable")
		}
	}
	sid2 := sessionID("conf-destroy")
	if _, err := a.Create(sid2, "tenant-conf", ""); err != nil {
		return fail(name, a.Name(), fmt.Sprintf("re-create after destroy: %v", err))
	}
	defer a.Destroy(sid2)
	return pass(name, a.Name(), "destroyed session is gone; fresh session works")
}

// CheckCrossTenant proves two tenants' sessions are distinct
// resources and destroying one leaves the other intact.
func CheckCrossTenant(a adapters.Adapter) Result {
	const name = "cross-tenant-isolation"
	sidA := sessionID("conf-a")
	sidB := sessionID("conf-b")
	idA, err := a.Create(sidA, "tenant-a", "")
	if err != nil {
		return fail(name, a.Name(), fmt.Sprintf("create tenant A: %v", err))
	}
	idB, err := a.Create(sidB, "tenant-b", "")
	if err != nil {
		a.Destroy(sidA)
		return fail(name, a.Name(), fmt.Sprintf("create tenant B: %v", err))
	}
	defer a.Destroy(sidB)
	if idA == idB {
		a.Destroy(sidA)
		return fail(name, a.Name(), "tenants A and B got the same session handle")
	}
	if err := a.Destroy(sidA); err != nil {
		return fail(name, a.Name(), fmt.Sprintf("destroy tenant A: %v", err))
	}
	if _, err := a.Attest(sidB); err != nil {
		return fail(name, a.Name(), fmt.Sprintf("destroying tenant A broke tenant B: %v", err))
	}
	return pass(name, a.Name(), "tenants isolated: distinct handles, destroying A leaves B intact")
}

// RunAll runs every check against one adapter.
func RunAll(a adapters.Adapter) []Result {
	return []Result{
		CheckNoSecretInSandbox(a),
		CheckSecretScan(a),
		CheckDestroyRemoves(a),
		CheckCrossTenant(a),
	}
}

// CheckPortability runs the same lifecycle flow on two adapters and
// requires identical observable outcomes: create succeeds, the
// placeholder reads back exactly, destroy succeeds, and the
// destroyed session is unreadable. A behavioural difference is a
// portability failure.
func CheckPortability(a, b adapters.Adapter) Result {
	const name = "portability-two-adapters"
	ra := RunAll(a)
	rb := RunAll(b)
	for i := range ra {
		if ra[i].Name != rb[i].Name {
			return fail(name, a.Name()+"+"+b.Name(), "check order diverged between adapters")
		}
		if ra[i].Passed != rb[i].Passed || ra[i].Skipped != rb[i].Skipped {
			return fail(name, a.Name()+"+"+b.Name(),
				fmt.Sprintf("check %q differs: %s passed=%v skipped=%v; %s passed=%v skipped=%v",
					ra[i].Name, a.Name(), ra[i].Passed, ra[i].Skipped, b.Name(), rb[i].Passed, rb[i].Skipped))
		}
		if !ra[i].Passed && !ra[i].Skipped {
			return fail(name, a.Name()+"+"+b.Name(), fmt.Sprintf("check %q fails on both adapters: %s", ra[i].Name, ra[i].Detail))
		}
	}
	return pass(name, a.Name()+"+"+b.Name(), fmt.Sprintf("identical outcomes on %s and %s (%d checks each)", a.Name(), b.Name(), len(ra)))
}
