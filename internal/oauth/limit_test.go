package oauth

import (
	"testing"
	"time"
)

func TestIPLimiterEvictsOldestAddress(t *testing.T) {
	limiter := newIPLimiter(1, time.Minute)
	limiter.maxIPs = 2
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	if ok, _ := limiter.allow("192.0.2.1", now); !ok {
		t.Fatal("first address was limited")
	}
	if ok, _ := limiter.allow("192.0.2.2", now); !ok {
		t.Fatal("second address was limited")
	}
	if ok, _ := limiter.allow("192.0.2.3", now); !ok {
		t.Fatal("third address was limited")
	}
	if len(limiter.hits) != 2 {
		t.Fatalf("tracked addresses = %d, want 2", len(limiter.hits))
	}
	if _, ok := limiter.hits["192.0.2.1"]; ok {
		t.Fatal("oldest address was not evicted")
	}
}
