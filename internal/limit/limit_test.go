package limit

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLimiterEvictsOldestAddress(t *testing.T) {
	limiter := NewLimiter(1, time.Minute)
	limiter.SetMaxTracked(2)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	if ok, _ := limiter.Allow("192.0.2.1", now); !ok {
		t.Fatal("first address was limited")
	}
	if ok, _ := limiter.Allow("192.0.2.2", now); !ok {
		t.Fatal("second address was limited")
	}
	if ok, _ := limiter.Allow("192.0.2.3", now); !ok {
		t.Fatal("third address was limited")
	}
	if limiter.Tracked() != 2 {
		t.Fatalf("tracked addresses = %d, want 2", limiter.Tracked())
	}
	if limiter.OrderLen() != 2 {
		t.Fatalf("order length = %d, want 2", limiter.OrderLen())
	}
	if limiter.Has("192.0.2.1") {
		t.Fatal("oldest address was not evicted")
	}
	if !limiter.Has("192.0.2.2") || !limiter.Has("192.0.2.3") {
		t.Fatal("newer addresses were evicted")
	}
}

func TestLimiterDropsEntriesOlderThanWindow(t *testing.T) {
	limiter := NewLimiter(1, time.Minute)
	start := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	if ok, _ := limiter.Allow("192.0.2.1", start); !ok {
		t.Fatal("first request was limited")
	}
	if limiter.Tracked() != 1 {
		t.Fatalf("tracked = %d, want 1", limiter.Tracked())
	}
	later := start.Add(time.Minute + time.Second)
	if ok, _ := limiter.Allow("192.0.2.2", later); !ok {
		t.Fatal("later address was limited")
	}
	if limiter.Tracked() != 1 {
		t.Fatalf("tracked after expiry = %d, want 1", limiter.Tracked())
	}
	if limiter.OrderLen() != 1 {
		t.Fatalf("order length after expiry = %d, want 1", limiter.OrderLen())
	}
}

func TestLimiterExpiryKeepsMemoryBounded(t *testing.T) {
	limiter := NewLimiter(1, time.Minute)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 20000; i++ {
		if ok, _ := limiter.Allow("192.0.2.1", now); !ok {
			t.Fatalf("cycle %d was limited", i)
		}
		if limiter.Tracked() > 1 || limiter.OrderLen() > 1 {
			t.Fatalf("cycle %d tracked=%d order=%d", i, limiter.Tracked(), limiter.OrderLen())
		}
		now = now.Add(time.Minute + time.Second)
	}
	if limiter.Tracked() != 1 || limiter.OrderLen() != 1 {
		t.Fatalf("final tracked=%d order=%d", limiter.Tracked(), limiter.OrderLen())
	}
}

func TestLimiterCapKeepsMemoryBounded(t *testing.T) {
	limiter := NewLimiter(1, time.Minute)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < MaxTracked+50; i++ {
		_, _ = limiter.Allow(fmt.Sprintf("addr-%d", i), now)
		if limiter.Tracked() > MaxTracked || limiter.OrderLen() > MaxTracked {
			t.Fatalf("tracked=%d order=%d", limiter.Tracked(), limiter.OrderLen())
		}
	}
}

func TestClientAddrIgnoresForwardedWithoutTrustedProxy(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/token", nil)
	req.RemoteAddr = "198.51.100.7:4444"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := ClientAddr(req, nil); got != "198.51.100.7" {
		t.Fatalf("addr = %q", got)
	}
	proxies, err := ParseProxies([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := ClientAddr(req, proxies); got != "198.51.100.7" {
		t.Fatalf("untrusted direct addr = %q", got)
	}
}

func TestClientAddrUsesRightmostUntrustedForwarded(t *testing.T) {
	proxies, err := ParseProxies([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/token", nil)
	req.RemoteAddr = "127.0.0.1:9999"
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.7")
	if got := ClientAddr(req, proxies); got != "198.51.100.7" {
		t.Fatalf("addr = %q", got)
	}
}

func TestClientAddrFallsBackWhenForwardedMissing(t *testing.T) {
	proxies, err := ParseProxies([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/token", nil)
	req.RemoteAddr = "127.0.0.1:9999"
	if got := ClientAddr(req, proxies); got != "127.0.0.1" {
		t.Fatalf("addr = %q", got)
	}
}

func TestClientAddrStopsOnUnparseableForwardedHop(t *testing.T) {
	proxies, err := ParseProxies([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []string{
		"203.0.113.9, not-an-ip",
		"203.0.113.9, fe80::1%eth0",
		"203.0.113.9, garbage",
	}
	for _, header := range cases {
		req := httptest.NewRequest(http.MethodPost, "/token", nil)
		req.RemoteAddr = "127.0.0.1:9999"
		req.Header.Set("X-Forwarded-For", header)
		if got := ClientAddr(req, proxies); got != "127.0.0.1" {
			t.Fatalf("header %q addr = %q, want direct peer", header, got)
		}
	}
}

func TestClientAddrKeysIPv6BySlash64(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/token", nil)
	req.RemoteAddr = "[2001:db8:1:2:3:4:5:6]:4444"
	if got := ClientAddr(req, nil); got != "2001:db8:1:2::" {
		t.Fatalf("ipv6 addr = %q", got)
	}
	req.RemoteAddr = "[2001:db8:1:2:aaaa::1]:4444"
	if got := ClientAddr(req, nil); got != "2001:db8:1:2::" {
		t.Fatalf("same /64 addr = %q", got)
	}
}

func TestClientAddrKeepsIPv4MappedAsIPv4(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/token", nil)
	req.RemoteAddr = "[::ffff:192.0.2.10]:4444"
	if got := ClientAddr(req, nil); got != "192.0.2.10" {
		t.Fatalf("mapped addr = %q", got)
	}
}

func TestClientAddrStripsRemoteZoneID(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/token", nil)
	req.RemoteAddr = "[fe80::1%eth0]:4444"
	if got := ClientAddr(req, nil); got != "fe80::" {
		t.Fatalf("zoned addr = %q", got)
	}
}

func TestEnforceBodyRejectsOverLimit(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(strings.Repeat("a", 5)))
	rec := httptest.NewRecorder()
	if err := EnforceBody(rec, req, 4); err == nil || !TooLarge(err) {
		t.Fatalf("err = %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(strings.Repeat("a", 4)))
	if err := EnforceBody(rec, req, 4); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "aaaa" {
		t.Fatalf("body = %q", got)
	}
}
