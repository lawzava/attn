package ratelimit

import (
	"testing"
	"time"
)

func TestBucket(t *testing.T) {
	l := New(1, 3)
	now := time.Unix(0, 0)
	for i := 0; i < 3; i++ {
		if !l.Allow("a", now) {
			t.Fatalf("burst token %d refused", i)
		}
	}
	if l.Allow("a", now) {
		t.Fatal("fourth token allowed")
	}
	if !l.Allow("b", now) {
		t.Fatal("keys share a bucket")
	}
	if !l.Allow("a", now.Add(time.Second)) {
		t.Fatal("no refill after a second")
	}
}

func TestBucketsArePrunedUnderManyKeys(t *testing.T) {
	l := New(1, 3)
	now := time.Unix(0, 0)
	for i := 0; i < 3*maxBuckets; i++ {
		l.Allow(string(rune(i)), now.Add(time.Duration(i)*time.Second))
	}
	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	if n > maxBuckets {
		t.Fatalf("%d buckets held", n)
	}
}
