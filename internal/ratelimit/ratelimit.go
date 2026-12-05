// Package ratelimit is a token-bucket rate limiter for the gateway
// and broker (spec §10, §22). A hijacked agent must hit a ceiling
// in minutes, not run unbounded until someone notices.
//
// Limits are per scope — agent, grant and destination — and are
// resolved from the applicable policies (most restrictive wins),
// with sensible defaults when a policy leaves them unset. A breach
// is not silent: the caller audits it and records a metric, so a
// breach is itself an alert event.
package ratelimit

import (
	"sync"
	"time"
)

// Scope is what a limit applies to.
type Scope string

const (
	ScopeAgent       Scope = "agent"
	ScopeGrant       Scope = "grant"
	ScopeDestination Scope = "destination"
)

// Limit is one token-bucket configuration. PerMinute is the
// sustained rate; Burst is the bucket capacity (how many calls may
// land at once). A zero PerMinute means "no limit configured" —
// callers must resolve it to a default before calling Allow.
type Limit struct {
	PerMinute int
	Burst     int
}

// DefaultLimits are the platform defaults (spec §10): an agent may
// sustain 60 calls/min (burst 15), a single grant 30/min (burst 8),
// and one destination 20/min (burst 5). Tight enough that a
// hijacked agent hits a ceiling within a minute; loose enough for
// normal tool-call traffic. Tenants narrow them via policy.
func DefaultLimits(scope Scope) Limit {
	switch scope {
	case ScopeGrant:
		return Limit{PerMinute: 30, Burst: 8}
	case ScopeDestination:
		return Limit{PerMinute: 20, Burst: 5}
	default: // ScopeAgent
		return Limit{PerMinute: 60, Burst: 15}
	}
}

// Resolve picks the effective limit for a scope from a list of
// policy-configured limits: the most restrictive non-zero value
// wins, and unset fields fall back to the default. A policy can
// only narrow the platform default, never widen it.
func Resolve(scope Scope, configured ...Limit) Limit {
	def := DefaultLimits(scope)
	out := def
	for _, c := range configured {
		if c.PerMinute > 0 && c.PerMinute < out.PerMinute {
			out.PerMinute = c.PerMinute
		}
		if c.Burst > 0 && c.Burst < out.Burst {
			out.Burst = c.Burst
		}
	}
	return out
}

// Limiter is the rate-limit seam. The in-process Limiter is the
// local-mode default; PostgresLimiter and RedisLimiter implement
// the same interface over a shared store, so a per-agent ceiling
// is enforced across replicas instead of per replica (v1.3, spec
// §10/§13). Allow must be atomic: two replicas racing on the last
// token must not both succeed. Remaining is advisory (a read, not
// a reservation) and may be approximate on shared backends.
type Limiter interface {
	Allow(key string, lim Limit) (bool, time.Duration)
	Remaining(key string, lim Limit) float64
}

// Compile-time checks: every backend implements Limiter.
var (
	_ Limiter = (*LimiterImpl)(nil)
)

type bucket struct {
	tokens float64
	last   time.Time
}

// LimiterImpl is a thread-safe in-process token bucket per key.
// Keys are scoped strings such as "agent:<id>" — callers build
// them, so the limiter never has to know about tenants or grants.
//
// Renamed from Limiter in v1.3 (Limiter is now the interface);
// New still returns the in-process implementation.
type LimiterImpl struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time // nil = time.Now; injectable for tests
}

// New returns an empty in-process limiter.
func New() *LimiterImpl {
	return &LimiterImpl{buckets: map[string]*bucket{}}
}

func (l *LimiterImpl) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// Allow consumes one token for key under lim. It returns false
// when the bucket is empty, plus how long to wait for one token
// (Retry-After). The bucket refills at lim.PerMinute per minute,
// capped at lim.Burst.
func (l *LimiterImpl) Allow(key string, lim Limit) (bool, time.Duration) {
	if lim.PerMinute <= 0 {
		return true, 0 // no limit configured: unlimited
	}
	burst := lim.Burst
	if burst <= 0 {
		burst = 1
	}
	now := l.clock()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: float64(burst), last: now}
		l.buckets[key] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * float64(lim.PerMinute) / 60.0
		if b.tokens > float64(burst) {
			b.tokens = float64(burst)
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	// Time until one token refills.
	deficit := 1 - b.tokens
	wait := time.Duration(deficit * 60.0 / float64(lim.PerMinute) * float64(time.Second))
	return false, wait
}

// Remaining reports how many tokens are currently available for
// key under lim, without consuming one. Used by the status endpoint.
func (l *LimiterImpl) Remaining(key string, lim Limit) float64 {
	if lim.PerMinute <= 0 {
		return -1 // unlimited
	}
	now := l.clock()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		if lim.Burst > 0 {
			return float64(lim.Burst)
		}
		return 1
	}
	tokens := b.tokens + now.Sub(b.last).Seconds()*float64(lim.PerMinute)/60.0
	if max := float64(lim.Burst); tokens > max {
		tokens = max
	}
	if tokens < 0 {
		tokens = 0
	}
	return tokens
}

// Reset clears all buckets. Tests only.
func (l *LimiterImpl) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buckets = map[string]*bucket{}
}
