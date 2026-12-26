package auth

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// Limiter is a token bucket per key, such as a client address.
type Limiter struct {
	burst  float64
	refill time.Duration // time to regain one request
	now    func() time.Time

	mu      sync.Mutex
	buckets map[string]bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

const maxBuckets = 10_000

// NewLimiter allows burst requests at once and one more every refill.
func NewLimiter(burst int, refill time.Duration) *Limiter {
	return &Limiter{burst: float64(burst), refill: refill, now: time.Now, buckets: map[string]bucket{}}
}

// Allow reports whether key may proceed.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.buckets) >= maxBuckets {
		full := time.Duration(l.burst) * l.refill
		for k, b := range l.buckets {
			if now.Sub(b.at) >= full {
				delete(l.buckets, k)
			}
		}
		if _, known := l.buckets[key]; !known && len(l.buckets) >= maxBuckets {
			return false
		}
	}
	b, ok := l.buckets[key]
	if !ok {
		b = bucket{tokens: l.burst, at: now}
	}
	b.tokens = min(l.burst, b.tokens+float64(now.Sub(b.at))/float64(l.refill))
	b.at = now
	allowed := b.tokens >= 1
	if allowed {
		b.tokens--
	}
	l.buckets[key] = b
	return allowed
}

// Wait blocks until key may proceed; it returns false when ctx ends first.
func (l *Limiter) Wait(ctx context.Context, key string) bool {
	for !l.Allow(key) {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(l.refill):
		}
	}
	return true
}

// FailureGuard bounds guessing of short secrets. Each source may fail a few
// times per window, and all sources together have a ceiling, so one client
// cannot spoil the attempts of another.
type FailureGuard struct {
	perSource, total int
	window           time.Duration
	now              func() time.Time

	mu       sync.Mutex
	sources  map[string]tally
	everyone tally
}

type tally struct {
	failures int
	since    time.Time
}

// NewFailureGuard allows perSource failures per source and total failures
// altogether within window.
func NewFailureGuard(perSource, total int, window time.Duration) *FailureGuard {
	return &FailureGuard{perSource: perSource, total: total, window: window, now: time.Now, sources: map[string]tally{}}
}

// SourceKey groups an IPv6 /64, which one host usually owns entirely.
func SourceKey(address string) string {
	addr, err := netip.ParseAddr(address)
	if err != nil || addr.Unmap().Is4() {
		return address
	}
	prefix, err := addr.Prefix(64)
	if err != nil {
		return address
	}
	return prefix.String()
}

func (g *FailureGuard) current(t tally) tally {
	if now := g.now(); now.Sub(t.since) >= g.window {
		return tally{since: now}
	}
	return t
}

// Allow reserves an attempt. It counts as failed until Succeeded takes it
// back, so parallel guesses cannot slip past the limit.
func (g *FailureGuard) Allow(source string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.sources) >= maxBuckets {
		for k, t := range g.sources {
			if g.now().Sub(t.since) >= g.window {
				delete(g.sources, k)
			}
		}
	}
	mine, everyone := g.current(g.sources[source]), g.current(g.everyone)
	if mine.failures >= g.perSource || everyone.failures >= g.total {
		return false
	}
	mine.failures++
	everyone.failures++
	g.sources[source], g.everyone = mine, everyone
	return true
}

// Succeeded returns the attempt that Allow reserved.
func (g *FailureGuard) Succeeded(source string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if t := g.sources[source]; t.failures > 0 {
		t.failures--
		g.sources[source] = t
	}
	if g.everyone.failures > 0 {
		g.everyone.failures--
	}
}
