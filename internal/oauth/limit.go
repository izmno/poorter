package oauth

import (
	"net"
	"sync"
	"time"
)

type ipLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string][]time.Time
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
	if len(kept) >= l.limit {
		l.hits[ip] = kept
		retry := l.window - now.Sub(kept[0])
		if retry < time.Second {
			retry = time.Second
		}
		return false, retry
	}
	l.hits[ip] = append(kept, now)
	if len(l.hits) > 4096 {
		l.pruneLocked(cutoff)
	}
	return true, 0
}

func (l *ipLimiter) pruneLocked(cutoff time.Time) {
	for ip, hits := range l.hits {
		alive := hits[:0]
		for _, hit := range hits {
			if hit.After(cutoff) {
				alive = append(alive, hit)
			}
		}
		if len(alive) == 0 {
			delete(l.hits, ip)
			continue
		}
		l.hits[ip] = alive
	}
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}
