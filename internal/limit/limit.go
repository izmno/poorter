// Package limit applies per-address rate limits, request body size limits,
// and trusted-proxy client address selection for public HTTP endpoints.
package limit

import (
	"bytes"
	"container/list"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultBody is the default request body limit in bytes.
	DefaultBody = 16384
	// DefaultAuthorizeRate is the default /authorize requests per minute.
	DefaultAuthorizeRate = 60
	// DefaultCallbackRate is the default /callback requests per minute.
	DefaultCallbackRate = 60
	// DefaultTokenRate is the default /token requests per minute.
	DefaultTokenRate = 30
	// DefaultRevokeRate is the default /revoke requests per minute.
	DefaultRevokeRate = 30
	// DefaultConsentRate is the default consent POST requests per minute.
	DefaultConsentRate = 30
	// MaxRate is the largest configurable requests-per-minute value.
	MaxRate = 10000
	// Window is the rate-limit window.
	Window = time.Minute
	// MaxTracked is the maximum number of client addresses stored per limiter.
	MaxTracked = 4096
)

type entry struct {
	hits []time.Time
	elem *list.Element
}

// Limiter counts requests per client address in a sliding window.
type Limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	maxIPs int
	hits   map[string]*entry
	order  *list.List
}

// NewLimiter returns a limiter that allows limit requests per window.
func NewLimiter(limit int, window time.Duration) *Limiter {
	if limit <= 0 {
		limit = DefaultTokenRate
	}
	if window <= 0 {
		window = Window
	}
	return &Limiter{
		limit:  limit,
		window: window,
		maxIPs: MaxTracked,
		hits:   map[string]*entry{},
		order:  list.New(),
	}
}

// Allow reports whether ip may proceed at now. On refusal it returns the
// duration until the oldest counted request leaves the window.
func (l *Limiter) Allow(ip string, now time.Time) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	if ip == "" {
		ip = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(now)
	ent, seen := l.hits[ip]
	if !seen {
		ent = l.rememberLocked(ip)
	}
	cutoff := now.Add(-l.window)
	kept := ent.hits[:0]
	for _, hit := range ent.hits {
		if hit.After(cutoff) {
			kept = append(kept, hit)
		}
	}
	if len(kept) >= l.limit {
		ent.hits = kept
		retry := l.window - now.Sub(kept[0])
		if retry < time.Second {
			retry = time.Second
		}
		return false, retry
	}
	ent.hits = append(kept, now)
	if len(l.hits) > l.maxIPs {
		l.evictOldestLocked()
	}
	return true, 0
}

// Tracked reports how many client addresses the limiter currently stores.
func (l *Limiter) Tracked() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.hits)
}

// OrderLen reports the eviction-queue length. Tests use it to check bounds.
func (l *Limiter) OrderLen() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.order.Len()
}

// Has reports whether ip is currently stored.
func (l *Limiter) Has(ip string) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.hits[ip]
	return ok
}

// SetMaxTracked lowers or raises the stored-address cap. Tests use it.
func (l *Limiter) SetMaxTracked(n int) {
	if l == nil || n <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maxIPs = n
	for len(l.hits) > l.maxIPs {
		l.evictOldestLocked()
	}
}

func (l *Limiter) sweepLocked(now time.Time) {
	cutoff := now.Add(-l.window)
	for ip, ent := range l.hits {
		kept := ent.hits[:0]
		for _, hit := range ent.hits {
			if hit.After(cutoff) {
				kept = append(kept, hit)
			}
		}
		if len(kept) == 0 {
			l.removeLocked(ip, ent)
			continue
		}
		ent.hits = kept
	}
}

func (l *Limiter) rememberLocked(ip string) *entry {
	for len(l.hits) >= l.maxIPs {
		l.evictOldestLocked()
	}
	ent := &entry{}
	ent.elem = l.order.PushBack(ip)
	l.hits[ip] = ent
	return ent
}

func (l *Limiter) evictOldestLocked() {
	front := l.order.Front()
	if front == nil {
		return
	}
	ip, _ := front.Value.(string)
	if ent, ok := l.hits[ip]; ok {
		l.removeLocked(ip, ent)
		return
	}
	l.order.Remove(front)
}

func (l *Limiter) removeLocked(ip string, ent *entry) {
	delete(l.hits, ip)
	if ent != nil && ent.elem != nil {
		l.order.Remove(ent.elem)
		ent.elem = nil
	}
}

// Proxies is a set of trusted proxy addresses and networks.
type Proxies struct {
	nets []*net.IPNet
}

// ParseProxies parses IP addresses and CIDR prefixes.
func ParseProxies(values []string) (*Proxies, error) {
	out := &Proxies{}
	for i, raw := range values {
		item := strings.TrimSpace(raw)
		if item == "" {
			return nil, fmt.Errorf("trusted_proxies[%d] is empty", i)
		}
		if strings.Contains(item, "/") {
			_, network, err := net.ParseCIDR(item)
			if err != nil {
				return nil, fmt.Errorf("trusted_proxies[%d] is not a valid address", i)
			}
			out.nets = append(out.nets, network)
			continue
		}
		ip := parseIP(item)
		if ip == nil {
			return nil, fmt.Errorf("trusted_proxies[%d] is not a valid address", i)
		}
		bits := 128
		if ip.To4() != nil {
			ip = ip.To4()
			bits = 32
		}
		out.nets = append(out.nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return out, nil
}

func (p *Proxies) contains(ip net.IP) bool {
	if p == nil || ip == nil {
		return false
	}
	for _, network := range p.nets {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientAddr returns the rate-limit key for r. The direct connection host is
// used unless that host is a configured trusted proxy, in which case the
// rightmost valid X-Forwarded-For address that is not a trusted proxy is used.
// IPv6 keys use the /64 prefix. IPv4 and IPv4-mapped addresses use /32.
func ClientAddr(r *http.Request, proxies *Proxies) string {
	directIP := parseRemoteIP(r.RemoteAddr)
	direct := rateKey(directIP, remoteHost(r.RemoteAddr))
	if proxies == nil || len(proxies.nets) == 0 {
		return direct
	}
	if !proxies.contains(directIP) {
		return direct
	}
	hops := forwardedHops(r.Header.Values("X-Forwarded-For"))
	for i := len(hops) - 1; i >= 0; i-- {
		ip := parseForwardedHop(hops[i])
		if ip == nil {
			return direct
		}
		if proxies.contains(ip) {
			continue
		}
		return rateKey(ip, "")
	}
	return direct
}

func remoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func parseRemoteIP(remoteAddr string) net.IP {
	return parseIP(stripZone(remoteHost(remoteAddr)))
}

func forwardedHops(values []string) []string {
	var out []string
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			out = append(out, strings.TrimSpace(part))
		}
	}
	return out
}

func parseForwardedHop(item string) net.IP {
	if item == "" {
		return nil
	}
	if host, _, err := net.SplitHostPort(item); err == nil {
		item = host
	}
	item = strings.Trim(item, "[]")
	return parseIP(item)
}

func parseIP(value string) net.IP {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	return net.ParseIP(value)
}

func stripZone(host string) string {
	host = strings.Trim(host, "[]")
	if i := strings.LastIndex(host, "%"); i >= 0 {
		return host[:i]
	}
	return host
}

func rateKey(ip net.IP, fallback string) string {
	if ip == nil {
		return fallback
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return fallback
	}
	masked := make(net.IP, net.IPv6len)
	copy(masked, ip16)
	for i := 8; i < net.IPv6len; i++ {
		masked[i] = 0
	}
	return masked.String()
}

// EnforceBody reads r.Body through http.MaxBytesReader and replaces the body
// with the buffered bytes. A body larger than max returns an error.
func EnforceBody(w http.ResponseWriter, r *http.Request, max int64) error {
	if max <= 0 {
		max = DefaultBody
	}
	if r.Body == nil {
		r.Body = http.NoBody
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, max)
	data, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if err != nil {
		r.Body = http.NoBody
		return err
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	r.ContentLength = int64(len(data))
	return nil
}

// TooLarge reports whether err is an http.MaxBytesReader overflow.
func TooLarge(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

// RetryAfter formats d as whole seconds for the Retry-After header.
func RetryAfter(d time.Duration) string {
	sec := int(d.Seconds())
	if sec < 1 {
		sec = 1
	}
	return strconv.Itoa(sec)
}

// Gate applies one endpoint's rate and body limits.
type Gate struct {
	Limiter *Limiter
	Body    int64
	Proxies *Proxies
	Now     func() time.Time
}

// Result is the outcome of a Gate check.
type Result int

const (
	// Allowed means the request is within both limits.
	Allowed Result = iota
	// TooManyRequests means the client address exceeded the rate limit.
	TooManyRequests
	// BodyTooLarge means the request body exceeded the size limit.
	BodyTooLarge
	// BodyUnreadable means the request body could not be read.
	BodyUnreadable
)

// Check applies the rate limit, then the body limit.
func (g *Gate) Check(w http.ResponseWriter, r *http.Request) (Result, time.Duration) {
	if g == nil {
		return Allowed, 0
	}
	now := time.Now().UTC()
	if g.Now != nil {
		now = g.Now()
	}
	if g.Limiter != nil {
		if ok, retry := g.Limiter.Allow(ClientAddr(r, g.Proxies), now); !ok {
			return TooManyRequests, retry
		}
	}
	if err := EnforceBody(w, r, g.Body); err != nil {
		if TooLarge(err) {
			return BodyTooLarge, 0
		}
		return BodyUnreadable, 0
	}
	return Allowed, 0
}

// WritePlain writes a generic limit response with no request data.
func WritePlain(w http.ResponseWriter, status int, retry time.Duration) {
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", RetryAfter(retry))
		http.Error(w, "too many requests", status)
		return
	}
	http.Error(w, "request entity too large", status)
}
