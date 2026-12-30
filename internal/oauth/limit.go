package oauth

import (
	"net"
	"sync"
	"time"
)

const maxTrackedRateLimitIPs = 4096

type ipLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	maxIPs int
	hits   map[string][]time.Time
	order  []string
}

func newIPLimiter(limit int, window time.Duration) *ipLimiter {
	if limit <= 0 {
		limit = defaultTokenRateLimit
	}
	if window <= 0 {
		window = time.Minute
	}
	return &ipLimiter{
		limit:  limit,
		window: window,
		maxIPs: maxTrackedRateLimitIPs,
		hits:   map[string][]time.Time{},
	}
}

func (l *ipLimiter) allow(ip string, now time.Time) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	if ip == "" {
		ip = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	kept := l.hits[ip][:0]
	for _, hit := range l.hits[ip] {
		if hit.After(cutoff) {
			kept = append(kept, hit)
		}
	}
	if _, seen := l.hits[ip]; !seen {
		l.rememberLocked(ip)
	}
	if len(kept) >= l.limit {
		l.hits[ip] = kept
		retry := l.window - now.Sub(kept[0])
		if retry < time.Second {
			retry = time.Second
		}
		return false, retry
	}
	l.hits[ip] = append(kept, now)
	if len(l.hits) > l.maxIPs {
		l.evictOldestLocked()
	}
	return true, 0
}

func (l *ipLimiter) rememberLocked(ip string) {
	l.order = append(l.order, ip)
	for len(l.hits) >= l.maxIPs && len(l.order) > 0 {
		l.evictOldestLocked()
	}
}

func (l *ipLimiter) evictOldestLocked() {
	for len(l.order) > 0 {
		oldest := l.order[0]
		l.order = l.order[1:]
		if _, ok := l.hits[oldest]; !ok {
			continue
		}
		delete(l.hits, oldest)
		return
	}
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}
