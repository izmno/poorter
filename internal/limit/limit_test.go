package limit

import (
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
