package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/izmno/poorter/internal/store"
)

const (
	healthPath  = "/healthz"
	readyPath   = "/readyz"
	metricsPath = "/metrics"
	tokenPath   = "/token"
	revokePath  = "/revoke"

	healthBody    = "ok"
	readyBody     = "ok"
	notReadyBody  = "not ready"
	opsPlainType  = "text/plain; charset=utf-8"
	metricsType   = "text/plain; version=0.0.4; charset=utf-8"
	opsCache      = "no-store"
	readyTimeout  = 2 * time.Second
	maxObserveLen = 4 << 10
)

const (
	metricFailedLogins     = "poorter_failed_logins_total"
	metricTokenErrors      = "poorter_token_errors_total"
	metricCIMDFetchErrors  = "poorter_cimd_fetch_errors_total"
	metricDCRRegistrations = "poorter_dcr_registrations_total"
	metricRefreshReuse     = "poorter_refresh_reuse_detections_total"
)

// Metrics holds process-lifetime counters. Values have no labels, so scrapes
// cannot pick up client ids, user ids, tokens, or addresses from requests.
type Metrics struct {
	failedLogins     atomic.Uint64
	tokenErrors      atomic.Uint64
	cimdFetchErrors  atomic.Uint64
	dcrRegistrations atomic.Uint64
	refreshReuse     atomic.Uint64
}

func newMetrics() *Metrics {
	return &Metrics{}
}

func (m *Metrics) IncFailedLogins() {
	if m != nil {
		m.failedLogins.Add(1)
	}
}

func (m *Metrics) IncTokenErrors() {
	if m != nil {
		m.tokenErrors.Add(1)
	}
}

func (m *Metrics) IncCIMDFetchErrors() {
	if m != nil {
		m.cimdFetchErrors.Add(1)
	}
}

func (m *Metrics) IncDCRRegistrations() {
	if m != nil {
		m.dcrRegistrations.Add(1)
	}
}

func (m *Metrics) IncRefreshReuseDetections() {
	if m != nil {
		m.refreshReuse.Add(1)
	}
}

func (m *Metrics) writeText(w io.Writer) {
	if m == nil {
		m = newMetrics()
	}
	writeCounter(w, metricFailedLogins, "Failed login attempts.", m.failedLogins.Load())
	writeCounter(w, metricTokenErrors, "Token endpoint errors.", m.tokenErrors.Load())
	writeCounter(w, metricCIMDFetchErrors, "Client ID metadata document fetch errors.", m.cimdFetchErrors.Load())
	writeCounter(w, metricDCRRegistrations, "Dynamic client registrations.", m.dcrRegistrations.Load())
	writeCounter(w, metricRefreshReuse, "Refresh token reuse detections.", m.refreshReuse.Load())
}

func writeCounter(w io.Writer, name, help string, value uint64) {
	_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, value)
}

type readyCheck func(context.Context) error

type opsHandler struct {
	protocol http.Handler
	metrics  *Metrics
	ready    readyCheck
	timeout  time.Duration
}

func newOpsHandler(protocol http.Handler, metrics *Metrics, ready readyCheck) *opsHandler {
	if metrics == nil {
		metrics = newMetrics()
	}
	return &opsHandler{
		protocol: protocol,
		metrics:  metrics,
		ready:    ready,
		timeout:  readyTimeout,
	}
}

func newServeHandler(protocol http.Handler, db *store.SQLStore, encodedMaster string, metrics *Metrics) http.Handler {
	return newOpsHandler(protocol, metrics, storeReadyCheck(db, encodedMaster))
}

func storeReadyCheck(db *store.SQLStore, encodedMaster string) readyCheck {
	return func(ctx context.Context) error {
		if db == nil {
			return errNotReady
		}
		if err := db.Ping(ctx); err != nil {
			return errNotReady
		}
		if err := verifySigningKeys(ctx, db, encodedMaster); err != nil {
			return errNotReady
		}
		return nil
	}
}

var errNotReady = fmt.Errorf("not ready")

func (h *opsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case healthPath:
		h.serveHealth(w, r)
	case readyPath:
		h.serveReady(w, r)
	case metricsPath:
		h.serveMetrics(w, r)
	default:
		h.serveProtocol(w, r)
	}
}

func (h *opsHandler) serveHealth(w http.ResponseWriter, r *http.Request) {
	if !allowGET(w, r) {
		return
	}
	writeOps(w, http.StatusOK, healthBody)
}

func (h *opsHandler) serveReady(w http.ResponseWriter, r *http.Request) {
	if !allowGET(w, r) {
		return
	}
	if h.ready == nil {
		writeOps(w, http.StatusServiceUnavailable, notReadyBody)
		return
	}
	timeout := h.timeout
	if timeout <= 0 {
		timeout = readyTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	if err := h.ready(ctx); err != nil {
		writeOps(w, http.StatusServiceUnavailable, notReadyBody)
		return
	}
	writeOps(w, http.StatusOK, readyBody)
}

func (h *opsHandler) serveMetrics(w http.ResponseWriter, r *http.Request) {
	if !allowGET(w, r) {
		return
	}
	w.Header().Set("Content-Type", metricsType)
	w.Header().Set("Cache-Control", opsCache)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	h.metrics.writeText(w)
}

func (h *opsHandler) serveProtocol(w http.ResponseWriter, r *http.Request) {
	if h.protocol == nil {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path != tokenPath && r.URL.Path != revokePath {
		h.protocol.ServeHTTP(w, r)
		return
	}
	rec := &observeWriter{ResponseWriter: w, status: http.StatusOK}
	h.protocol.ServeHTTP(rec, r)
	if rec.status >= 400 && tokenResponseIsError(rec.body.Bytes()) {
		h.metrics.IncTokenErrors()
	}
}

func allowGET(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet {
		return true
	}
	w.Header().Set("Allow", http.MethodGet)
	writeOps(w, http.StatusMethodNotAllowed, "method not allowed")
	return false
}

func writeOps(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", opsPlainType)
	w.Header().Set("Cache-Control", opsCache)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

type observeWriter struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
	wrote  bool
}

func (w *observeWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *observeWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	if w.body.Len() < maxObserveLen {
		remain := maxObserveLen - w.body.Len()
		if remain > len(p) {
			remain = len(p)
		}
		_, _ = w.body.Write(p[:remain])
	}
	return w.ResponseWriter.Write(p)
}

func tokenResponseIsError(body []byte) bool {
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return strings.Contains(string(body), "invalid_grant")
	}
	return payload.Error != ""
}
