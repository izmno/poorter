// Package fetch retrieves a client metadata document over HTTPS.
//
// The fetcher refuses unsafe URLs, follows no redirects, bounds the
// response size and duration, and rejects special-use addresses at dial
// time so a DNS answer that changes between lookup and connect cannot
// reach a private destination.
package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// MaxBodyBytes is the largest response body the fetcher will read.
	MaxBodyBytes = 5120
	// Timeout is the limit for one whole fetch, including DNS, connect,
	// TLS, headers, and body.
	Timeout = 5 * time.Second
)

var (
	// ErrInvalidURL is returned when the URL fails the metadata URL rules.
	ErrInvalidURL = errors.New("fetch: invalid url")
	// ErrSpecialUse is returned when a resolved or connected address is special-use.
	ErrSpecialUse = errors.New("fetch: special-use address")
	// ErrStatus is returned when the response status is not 200.
	ErrStatus = errors.New("fetch: unexpected status")
	// ErrTooLarge is returned when the response body exceeds MaxBodyBytes.
	ErrTooLarge = errors.New("fetch: body too large")
	// ErrTimeout is returned when the fetch exceeds Timeout.
	ErrTimeout = errors.New("fetch: timeout")
	// ErrNoAddress is returned when the host has no usable address.
	ErrNoAddress = errors.New("fetch: no address")
)

// Result is a successful metadata fetch.
type Result struct {
	Body   []byte
	Header http.Header
}

// StatusError is a non-200 metadata response. Code is the HTTP status.
type StatusError struct {
	Code int
}

func (e *StatusError) Error() string {
	if e == nil {
		return ErrStatus.Error()
	}
	return fmt.Sprintf("%s: %d", ErrStatus.Error(), e.Code)
}

func (e *StatusError) Unwrap() error {
	return ErrStatus
}

// StatusCode reports the HTTP status from err when the fetch failed with a
// non-200 response.
func StatusCode(err error) (int, bool) {
	var status *StatusError
	if errors.As(err, &status) && status != nil {
		return status.Code, true
	}
	return 0, false
}

// Options configures a Client. Zero values keep the production defaults.
// Tests supply Resolver, Dial, and TLSConfig so fetches stay on local servers.
type Options struct {
	Resolver  Resolver
	Dial      DialFunc
	TLSConfig *tls.Config
	Timeout   time.Duration
}

// Resolver looks up IP addresses for a host. Tests supply a controllable
// resolver so fetches never use the real network.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// DialFunc dials a checked address. Production uses a plain TCP dialer.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Client fetches one metadata document at a time. Concurrent Fetch calls
// on the same Client are independent.
type Client struct {
	resolver  Resolver
	dial      DialFunc
	tlsConfig *tls.Config
	timeout   time.Duration
	maxBody   int64
}

// New returns a Client that uses the system resolver, verifies TLS, and
// applies the metadata size and time limits.
func New() *Client {
	return NewWithOptions(Options{})
}

// NewWithOptions returns a Client with the given overrides.
func NewWithOptions(opts Options) *Client {
	d := &net.Dialer{Timeout: Timeout}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = Timeout
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	dial := opts.Dial
	if dial == nil {
		dial = d.DialContext
	}
	return &Client{
		resolver:  resolver,
		dial:      dial,
		tlsConfig: opts.TLSConfig,
		timeout:   timeout,
		maxBody:   MaxBodyBytes,
	}
}

// Fetch retrieves rawURL with the default client.
func Fetch(ctx context.Context, rawURL string) (Result, error) {
	return New().Fetch(ctx, rawURL)
}

// CheckURL reports whether rawURL meets the metadata URL rules. It does not
// perform DNS or network I/O.
func CheckURL(rawURL string) error {
	_, err := parseMetadataURL(rawURL)
	return err
}

// Fetch retrieves rawURL. It returns the body and headers only for a
// 200 response that arrives within the size and time limits.
func (c *Client) Fetch(ctx context.Context, rawURL string) (Result, error) {
	return c.do(ctx, http.MethodGet, rawURL, nil, "")
}

// PostForm sends an HTTPS POST with an application/x-www-form-urlencoded
// body. It applies the same URL, SSRF, size, and time limits as Fetch.
func (c *Client) PostForm(ctx context.Context, rawURL, formBody string) (Result, error) {
	return c.do(ctx, http.MethodPost, rawURL, strings.NewReader(formBody), "application/x-www-form-urlencoded")
}

func (c *Client) do(ctx context.Context, method, rawURL string, bodyReader io.Reader, contentType string) (Result, error) {
	if !isLocalUrl(rawURL) {
		return Result{}, fmt.Errorf("%w: invalid", ErrInvalidURL)
	}
	u, err := parseMetadataURL(rawURL)
	if err != nil {
		return Result{}, err
	}

	if ctx == nil {
		ctx = context.Background()
	}
	timeout := c.timeout
	if timeout <= 0 {
		timeout = Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Lookup before the HTTP round trip, then look up again at dial.
	// A name whose answer changes between those two points is refused
	// when the dial address is special-use.
	if _, err := c.resolveChecked(ctx, u.Hostname()); err != nil {
		return Result{}, err
	}

	safeURL, err := checkedRequestURL(u)
	if err != nil {
		return Result{}, err
	}
	req, err := http.NewRequestWithContext(ctx, method, safeURL, bodyReader)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	client := c.httpClient()
	resp, err := client.Do(req)
	if err != nil {
		return Result{}, mapFetchError(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return Result{}, &StatusError{Code: resp.StatusCode}
	}

	maxBody := c.maxBody
	if maxBody <= 0 {
		maxBody = MaxBodyBytes
	}
	if resp.ContentLength > maxBody {
		return Result{}, ErrTooLarge
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return Result{}, mapFetchError(ctx, err)
	}
	if ctx.Err() != nil {
		return Result{}, mapFetchError(ctx, ctx.Err())
	}
	if int64(len(body)) > maxBody {
		return Result{}, ErrTooLarge
	}

	header := resp.Header.Clone()
	if header == nil {
		header = make(http.Header)
	}
	return Result{Body: body, Header: header}, nil
}

func (c *Client) httpClient() *http.Client {
	tlsConfig := c.tlsConfig
	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tlsConfig = tlsConfig.Clone()
		if tlsConfig.MinVersion == 0 {
			tlsConfig.MinVersion = tls.VersionTLS12
		}
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           c.dialContext,
		ForceAttemptHTTP2:     true,
		DisableKeepAlives:     true,
		DisableCompression:    true,
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   c.timeout,
		ResponseHeaderTimeout: c.timeout,
		ExpectContinueTimeout: time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   c.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *Client) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := c.resolveChecked(ctx, host)
	if err != nil {
		return nil, err
	}

	dial := c.dial
	if dial == nil {
		d := &net.Dialer{Timeout: Timeout}
		dial = d.DialContext
	}

	var lastErr error
	for _, ip := range ips {
		if specialUse(ip) {
			return nil, fmt.Errorf("%w: %s", ErrSpecialUse, ip)
		}
		conn, err := dial(ctx, network, net.JoinHostPort(ip.String(), port))
		if err != nil {
			lastErr = err
			continue
		}
		if err := checkConnAddr(conn); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrNoAddress
}

func checkConnAddr(conn net.Conn) error {
	if conn == nil {
		return ErrNoAddress
	}
	ip := ipFromAddr(conn.RemoteAddr())
	if ip == nil {
		return fmt.Errorf("%w: missing remote address", ErrSpecialUse)
	}
	if specialUse(ip) {
		return fmt.Errorf("%w: %s", ErrSpecialUse, ip)
	}
	return nil
}

func ipFromAddr(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.IP
	case *net.UDPAddr:
		return a.IP
	case *net.IPAddr:
		return a.IP
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	if zone := strings.LastIndex(host, "%"); zone >= 0 {
		host = host[:zone]
	}
	return net.ParseIP(host)
}

func (c *Client) resolveChecked(ctx context.Context, host string) ([]net.IP, error) {
	if host == "" {
		return nil, fmt.Errorf("%w: empty host", ErrInvalidURL)
	}
	if zone := strings.LastIndex(host, "%"); zone >= 0 {
		host = host[:zone]
	}

	var ips []net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		ips = []net.IP{parsed}
	} else {
		resolver := c.resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		addrs, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, mapFetchError(ctx, err)
		}
		for _, addr := range addrs {
			if addr.IP == nil {
				continue
			}
			ips = append(ips, addr.IP)
		}
	}
	if len(ips) == 0 {
		return nil, ErrNoAddress
	}
	for _, ip := range ips {
		if specialUse(ip) {
			return nil, fmt.Errorf("%w: %s", ErrSpecialUse, ip)
		}
	}
	return ips, nil
}

func isLocalUrl(rawURL string) bool {
	_, err := parseMetadataURL(rawURL)
	return err == nil
}

func parseMetadataURL(rawURL string) (*url.URL, error) {
	if rawURL == "" {
		return nil, fmt.Errorf("%w: empty", ErrInvalidURL)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("%w: scheme", ErrInvalidURL)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("%w: host", ErrInvalidURL)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo", ErrInvalidURL)
	}
	if u.Fragment != "" || strings.Contains(rawURL, "#") {
		return nil, fmt.Errorf("%w: fragment", ErrInvalidURL)
	}
	if u.Opaque != "" {
		return nil, fmt.Errorf("%w: opaque", ErrInvalidURL)
	}
	if u.Path == "" || u.Path == "/" {
		return nil, fmt.Errorf("%w: path", ErrInvalidURL)
	}
	if hasDotSegments(u.Path) || hasDotSegments(u.RawPath) || hasDotSegments(rawPathFromURL(rawURL)) {
		return nil, fmt.Errorf("%w: dot segments", ErrInvalidURL)
	}
	return u, nil
}

func checkedRequestURL(u *url.URL) (string, error) {
	if u == nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return "", fmt.Errorf("%w: scheme", ErrInvalidURL)
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && specialUse(ip) {
		return "", fmt.Errorf("%w: %s", ErrSpecialUse, ip)
	}
	clean := &url.URL{
		Scheme:   "https",
		Host:     u.Host,
		Path:     u.Path,
		RawPath:  u.RawPath,
		RawQuery: u.RawQuery,
	}
	return clean.String(), nil
}

func rawPathFromURL(rawURL string) string {
	rest := rawURL
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		if rest[i] != '/' {
			return ""
		}
		path := rest[i:]
		if j := strings.IndexAny(path, "?#"); j >= 0 {
			path = path[:j]
		}
		return path
	}
	return ""
}

func hasDotSegments(path string) bool {
	if path == "" {
		return false
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
		unescaped, err := url.PathUnescape(seg)
		if err == nil && (unescaped == "." || unescaped == "..") {
			return true
		}
	}
	return false
}

func mapFetchError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrInvalidURL) || errors.Is(err, ErrSpecialUse) || errors.Is(err, ErrStatus) || errors.Is(err, ErrTooLarge) || errors.Is(err, ErrTimeout) || errors.Is(err, ErrNoAddress) {
		return err
	}
	var status *StatusError
	if errors.As(err, &status) {
		return err
	}
	if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w: %v", ErrTimeout, err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %v", ErrTimeout, err)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("%w: %v", ErrTimeout, err)
	}
	return err
}
