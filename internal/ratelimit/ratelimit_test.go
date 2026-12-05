package ratelimit

import (
	"testing"
	"time"
)

func TestAllowBurstThenDenies(t *testing.T) {
	l := New()
	now := time.Now()
	l.now = func() time.Time { return now }
	lim := Limit{PerMinute: 60, Burst: 3}
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("agent:a1", lim); !ok {
			t.Fatalf("call %d should be allowed (burst)", i)
		}
	}
	if ok, wait := l.Allow("agent:a1", lim); ok || wait <= 0 {
		t.Fatalf("4th call should be denied with a positive retry-after, got ok=%v wait=%v", ok, wait)
	}
}

func TestAllowRefillsOverTime(t *testing.T) {
	l := New()
	now := time.Now()
	l.now = func() time.Time { return now }
	lim := Limit{PerMinute: 60, Burst: 2} // 1 token/sec
	if ok, _ := l.Allow("k", lim); !ok {
		t.Fatal("first call denied")
	}
	if ok, _ := l.Allow("k", lim); !ok {
		t.Fatal("second call denied")
	}
	if ok, _ := l.Allow("k", lim); ok {
		t.Fatal("third call should be denied")
	}
	now = now.Add(2 * time.Second) // 2 tokens refill
	if ok, _ := l.Allow("k", lim); !ok {
		t.Fatal("call after refill denied")
	}
}

func TestAllowSustainedRate(t *testing.T) {
	l := New()
	now := time.Now()
	l.now = func() time.Time { return now }
	lim := Limit{PerMinute: 60, Burst: 1}
	allowed := 0
	for i := 0; i < 10; i++ {
		if ok, _ := l.Allow("k", lim); ok {
			allowed++
		}
		now = now.Add(time.Second)
	}
	// 1 burst + 1/sec for 9 more seconds = 10.
	if allowed != 10 {
		t.Fatalf("expected 10 allowed over 10s at 60/min, got %d", allowed)
	}
}

func TestKeysAreIndependent(t *testing.T) {
	l := New()
	lim := Limit{PerMinute: 60, Burst: 1}
	if ok, _ := l.Allow("agent:a", lim); !ok {
		t.Fatal("a denied")
	}
	if ok, _ := l.Allow("agent:b", lim); !ok {
		t.Fatal("b denied — buckets must be per key")
	}
	if ok, _ := l.Allow("agent:a", lim); ok {
		t.Fatal("a should be exhausted independently of b")
	}
}

func TestResolveMostRestrictiveWins(t *testing.T) {
	got := Resolve(ScopeAgent, Limit{PerMinute: 10, Burst: 2}, Limit{PerMinute: 30, Burst: 20})
	if got.PerMinute != 10 || got.Burst != 2 {
		t.Fatalf("most restrictive should win, got %+v", got)
	}
	// Unset (zero) fields fall back to the default, never to zero.
	got = Resolve(ScopeGrant)
	if got.PerMinute != 30 || got.Burst != 8 {
		t.Fatalf("default grant limit wrong: %+v", got)
	}
	// A policy can only narrow, never widen the default.
	got = Resolve(ScopeAgent, Limit{PerMinute: 1000, Burst: 1000})
	if got.PerMinute != 60 || got.Burst != 15 {
		t.Fatalf("policy must not widen the default, got %+v", got)
	}
}

func TestRemaining(t *testing.T) {
	l := New()
	lim := Limit{PerMinute: 60, Burst: 3}
	if r := l.Remaining("k", lim); r != 3 {
		t.Fatalf("fresh key should have full burst, got %v", r)
	}
	l.Allow("k", lim)
	if r := l.Remaining("k", lim); r < 2 || r > 2.01 {
		t.Fatalf("after one call remaining should be ~2, got %v", r)
	}
	if r := l.Remaining("k", Limit{PerMinute: 0}); r != -1 {
		t.Fatalf("unlimited should report -1, got %v", r)
	}
}

func TestUnlimitedWhenNoLimit(t *testing.T) {
	l := New()
	for i := 0; i < 100; i++ {
		if ok, _ := l.Allow("k", Limit{}); !ok {
			t.Fatal("zero limit must be unlimited")
		}
	}
}
