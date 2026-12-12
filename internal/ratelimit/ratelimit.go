// Package ratelimit is a small token bucket keyed by name.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter allows Burst events at once, refilled at Rate per second, per key.
type Limiter struct {
	Rate  float64
	Burst float64

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// maxBuckets bounds memory when keys are client addresses.
const maxBuckets = 4096

// New returns a limiter.
func New(rate, burst float64) *Limiter {
	return &Limiter{Rate: rate, Burst: burst, buckets: map[string]*bucket{}}
}

// Allow takes one token for key if one is available.
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxBuckets {
			l.prune(now)
		}
		b = &bucket{tokens: l.Burst, last: now}
		l.buckets[key] = b
	}
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = min(l.Burst, b.tokens+el*l.Rate)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Wait blocks until key has a token or done closes; it reports success.
func (l *Limiter) Wait(key string, done <-chan struct{}) bool {
	for {
		if l.Allow(key, time.Now()) {
			return true
		}
		t := time.NewTimer(time.Duration(float64(time.Second) / max(l.Rate, 0.001)))
		select {
		case <-done:
			t.Stop()
			return false
		case <-t.C:
		}
	}
}

// prune drops buckets that have refilled completely, which carry no state,
// and if that is not enough, every bucket: a reset costs callers one burst.
func (l *Limiter) prune(now time.Time) {
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*l.Rate >= l.Burst {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) >= maxBuckets {
		clear(l.buckets)
	}
}
