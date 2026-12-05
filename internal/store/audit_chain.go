// Audit hash chain (spec §11, v0.4c).
//
// Every AuditEvent is linked to the previous event for the same tenant:
// Hash = SHA-256 over a canonical encoding of the event, including
// PrevHash and the per-tenant chain sequence Seq. The chain is
// per-tenant, not global, so one tenant's events verify, prune and
// export independently of every other tenant's, and per-tenant
// retention (pruning) never breaks another tenant's chain.
//
// Hashing rules, chosen so a hash computed at append time still
// verifies after the event has been round-tripped through Postgres
// or the JSON file store:
//   - timestamps are truncated to microseconds (Postgres timestamptz
//     resolution) and rendered in UTC, RFC3339Nano.
//   - arguments are canonical JSON with sorted map keys
//     (encoding/json sorts map keys).
//   - the Hash field itself is never an input.
//   - secret-looking argument keys are redacted to "[redacted]"
//     before hashing, so the hash commits to the redacted record —
//     the record that is actually stored and exported.
//
// AuditAppend always (re)chains an event: it assigns Seq, PrevHash
// and Hash from the store's current per-tenant head. Callers must
// never set Hash themselves. Events received from another instance
// (audit sync) are verified standalone on receipt and then
// re-chained locally; the source instance remains authoritative for
// its own chain.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// RedactArguments returns a copy of args with any secret-looking key
// replaced by "[redacted]", recursing into nested maps and slices.
// The caller's map is never mutated. Keys are matched
// case-insensitively on segments split by '.', '_', '-' and ' '.
func RedactArguments(args map[string]any) map[string]any {
	if args == nil {
		return nil
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = redactAuditValue(k, v, 0)
	}
	return out
}

var auditSecretSegments = map[string]bool{
	"token": true, "access_token": true, "refresh_token": true,
	"secret": true, "password": true, "passwd": true,
	"authorization": true, "api_key": true, "apikey": true,
	"client_secret": true, "code": true, "gateway_key": true,
	"sync_token": true, "scim_token": true, "private_key": true,
	"session": true, "cookie": true, "bearer": true,
}

func redactAuditValue(key string, v any, depth int) any {
	if depth > 4 {
		return "[redacted: too deep]"
	}
	lower := strings.ToLower(key)
	// Match the whole key first ("api_key"), then its segments
	// ("access.token" -> "token").
	if auditSecretSegments[lower] {
		return "[redacted]"
	}
	for _, seg := range strings.FieldsFunc(lower, func(r rune) bool {
		return r == '.' || r == '_' || r == '-' || r == ' '
	}) {
		if auditSecretSegments[seg] {
			return "[redacted]"
		}
	}
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, vv := range t {
			out[k] = redactAuditValue(k, vv, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, vv := range t {
			out[i] = redactAuditValue(key, vv, depth+1)
		}
		return out
	default:
		return v
	}
}

// auditHashInput is the canonical, fixed-order encoding of an audit
// event used for hashing. encoding/json writes struct fields in
// declaration order and sorts map keys, so this is deterministic.
type auditHashInput struct {
	Seq                int64          `json:"seq"`
	PrevHash           string         `json:"prev_hash"`
	ID                 string         `json:"id"`
	Timestamp          string         `json:"timestamp"`
	TenantID           string         `json:"tenant_id"`
	Actor              string         `json:"actor"`
	Subject            string         `json:"subject"`
	ActChain           []string       `json:"act_chain"`
	GrantID            string         `json:"grant_id"`
	PermissionSet      string         `json:"permission_set"`
	Action             string         `json:"action"`
	Tool               string         `json:"tool"`
	Destination        string         `json:"destination"`
	Decision           string         `json:"decision"`
	Detail             string         `json:"detail"`
	Approver           string         `json:"approver"`
	Arguments          map[string]any `json:"arguments"`
	DataClassification string         `json:"data_classification"`
	TokenExpiresAt     string         `json:"token_expires_at"`
}

func hashTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
}

func hashTimePtr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return hashTime(*t)
}

// ComputeAuditHash returns the SHA-256 hex hash of an event as it
// would be stored: arguments redacted, timestamps truncated to
// microseconds. It does not mutate the event.
func ComputeAuditHash(e *AuditEvent) string {
	in := auditHashInput{
		Seq: e.Seq, PrevHash: e.PrevHash, ID: e.ID,
		Timestamp: hashTime(e.Timestamp), TenantID: e.TenantID,
		Actor: e.Actor, Subject: e.Subject, ActChain: e.ActChain,
		GrantID: e.GrantID, PermissionSet: e.PermissionSet,
		Action: e.Action, Tool: e.Tool, Destination: e.Destination,
		Decision: e.Decision, Detail: e.Detail, Approver: e.Approver,
		Arguments:          RedactArguments(e.Arguments),
		DataClassification: e.DataClassification,
		TokenExpiresAt:     hashTimePtr(e.TokenExpiresAt),
	}
	b, err := json.Marshal(in)
	if err != nil {
		// json.Marshal of this struct cannot fail in practice; fall
		// back to a hash of the error so the failure is visible.
		b = []byte(fmt.Sprintf("marshal error: %v", err))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifyAuditChain checks a per-tenant chain, given in ascending Seq
// order. anchor is the hash of the last event pruned by retention
// ("" when nothing was pruned): the first retained event must link
// to it, or have PrevHash "" when it is the genesis event. It returns
// the head hash of the last event, or an error naming the first
// broken link. An empty chain verifies with head "".
func VerifyAuditChain(events []*AuditEvent, anchor string) (string, error) {
	// Sort a copy by Seq so callers may pass newest-first lists.
	sorted := make([]*AuditEvent, len(events))
	copy(sorted, events)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Seq < sorted[j].Seq })
	prev := anchor
	var wantSeq int64 = 1
	if anchor != "" {
		// After a prune the next sequence is unknown from the
		// anchor alone; accept whatever Seq the first retained
		// event carries, then require continuity from there.
		if len(sorted) > 0 {
			wantSeq = sorted[0].Seq
		}
	}
	for i, e := range sorted {
		if e.Seq != wantSeq {
			return "", fmt.Errorf("audit chain broken at event %s: seq %d, want %d", e.ID, e.Seq, wantSeq)
		}
		if e.PrevHash != prev {
			return "", fmt.Errorf("audit chain broken at event %s (seq %d): prev_hash %q, want %q", e.ID, e.Seq, e.PrevHash, prev)
		}
		if got := ComputeAuditHash(e); e.Hash != "" && got != e.Hash {
			return "", fmt.Errorf("audit chain broken at event %s (seq %d): hash mismatch — event was modified after it was chained", e.ID, e.Seq)
		}
		if e.Hash == "" {
			return "", fmt.Errorf("audit chain broken at event %s (seq %d): event has no hash — it was written before chaining or stripped", e.ID, e.Seq)
		}
		prev = e.Hash
		wantSeq++
		_ = i
	}
	return prev, nil
}
