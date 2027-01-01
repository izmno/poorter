package oauth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/oidc"
	"github.com/izmno/poorter/internal/store"
)

var signedOutPageTemplate = template.Must(template.New("signed-out").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Signed out</title>
</head>
<body>
<p>You are signed out.</p>
</body>
</html>
`))

var logoutConfirmTemplate = template.Must(template.New("logout-confirm").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Sign out</title>
</head>
<body>
<p>Sign out of this browser?</p>
<form method="post" action="{{.Action}}">
{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
{{end}}<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit">Sign out</button>
</form>
</body>
</html>
`))

type logoutConfirmField struct {
	Name  string
	Value string
}

type logoutConfirmData struct {
	Action string
	CSRF   string
	Fields []logoutConfirmField
}

type logoutRequest struct {
	hint          string
	hasHint       bool
	clientID      string
	hasClientID   bool
	postLogoutURI string
	hasPostLogout bool
	state         string
	hasState      bool
	csrf          string
	duplicated    bool
	hintValid     bool
	hintClientID  string
	hintSubject   string
}

func (h *Handler) serveLogout(w http.ResponseWriter, r *http.Request) {
	setLogoutHeaders(w, false)
	req, ok := h.parseLogoutRequest(w, r)
	if !ok {
		return
	}

	if req.hasHint && req.hint != "" {
		verified, err := oidc.VerifyIDToken(r.Context(), oidc.IDTokenVerification{
			Issuer:      h.issuer,
			Keys:        h.keys,
			Now:         h.now(),
			Overlap:     oidc.DefaultOverlap,
			CheckExpiry: false,
		}, req.hint)
		if err == nil {
			req.hintValid = true
			req.hintClientID = verified.ClientID
			req.hintSubject = verified.Subject
		}
	}

	sessionHash, session, sessionLive := h.lookupLogoutSession(r)
	hintMatchesSession := req.hintValid && sessionLive && req.hintSubject != "" && req.hintSubject == session.UserID
	if r.Method == http.MethodGet && sessionLive && !hintMatchesSession {
		h.writeLogoutConfirm(w, r, req)
		return
	}
	if r.Method == http.MethodPost && sessionLive && !hintMatchesSession {
		if !h.logoutCSRFValid(r, req.csrf) {
			h.writeLogoutConfirm(w, r, req)
			return
		}
	}

	if sessionHash != "" && h.sessions != nil {
		if err := h.sessions.RevokeSession(context.WithoutCancel(r.Context()), sessionHash, h.now()); err != nil {
			h.log("session revocation failed")
			clearLogoutCookies(w)
			writeLogoutError(w)
			return
		}
	}
	clearLogoutCookies(w)

	target, redirect := h.logoutRedirectTarget(r, req)
	if redirect {
		params := url.Values{}
		if req.hasState {
			params.Set("state", req.state)
		}
		status := http.StatusFound
		if r.Method == http.MethodPost {
			status = http.StatusSeeOther
		}
		writeLogoutRedirect(w, target, params, status)
		return
	}
	writeSignedOutPage(w)
}

func (h *Handler) parseLogoutRequest(w http.ResponseWriter, r *http.Request) (logoutRequest, bool) {
	var values url.Values
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxLogoutBodyBytes)
		if err := r.ParseForm(); err != nil {
			writeSignedOutPage(w)
			return logoutRequest{}, false
		}
		values = r.PostForm
		if len(values) == 0 {
			values = r.Form
		}
	} else {
		values = r.URL.Query()
	}
	req := logoutRequest{
		duplicated: duplicatedLogoutParam(values),
	}
	req.hint, req.hasHint = queryValue(values, "id_token_hint")
	req.clientID, req.hasClientID = queryValue(values, "client_id")
	req.postLogoutURI, req.hasPostLogout = queryValue(values, "post_logout_redirect_uri")
	req.state, req.hasState = queryValue(values, "state")
	req.csrf, _ = queryValue(values, "csrf")
	return req, true
}

func duplicatedLogoutParam(values url.Values) bool {
	for _, key := range []string{"id_token_hint", "client_id", "post_logout_redirect_uri", "state", "csrf"} {
		if len(values[key]) > 1 {
			return true
		}
	}
	return false
}

func (h *Handler) lookupLogoutSession(r *http.Request) (string, store.Session, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return "", store.Session{}, false
	}
	hash := store.HashSessionID(cookie.Value)
	if h.sessions == nil {
		return hash, store.Session{}, false
	}
	rec, err := h.sessions.GetSession(r.Context(), hash)
	if err != nil {
		if !errors.Is(err, store.ErrSessionNotFound) {
			h.log("session lookup failed")
		}
		return hash, store.Session{}, false
	}
	if !sessionLive(rec, h.now(), h.sessionIdleLifetime, h.sessionAbsoluteLifetime) {
		return hash, rec, false
	}
	return hash, rec, true
}

func sessionLive(rec store.Session, now time.Time, idle, absolute time.Duration) bool {
	if !rec.RevokedAt.IsZero() {
		return false
	}
	if idle <= 0 {
		idle = defaultSessionIdleLifetime
	}
	if absolute <= 0 {
		absolute = defaultSessionAbsoluteLifetime
	}
	if !now.Before(rec.LastUsedAt.Add(idle)) {
		return false
	}
	if !now.Before(rec.CreatedAt.Add(absolute)) {
		return false
	}
	return true
}

func (h *Handler) logoutRedirectTarget(r *http.Request, req logoutRequest) (string, bool) {
	if req.duplicated || !req.hasPostLogout || req.postLogoutURI == "" {
		return "", false
	}
	if req.hasHint && !req.hintValid {
		return "", false
	}
	clientID := ""
	if req.hintValid {
		clientID = req.hintClientID
		if req.hasClientID && req.clientID != "" && req.clientID != clientID {
			return "", false
		}
	} else if req.hasClientID {
		clientID = req.clientID
	}
	if clientID == "" || h.clients == nil {
		return "", false
	}
	client, err := h.clients.Resolve(r.Context(), clientID)
	if err != nil {
		return "", false
	}
	if !client.AllowsPostLogoutRedirectURI(req.postLogoutURI) {
		return "", false
	}
	for _, registered := range client.PostLogoutRedirectURIs {
		if registered == req.postLogoutURI {
			return registered, true
		}
	}
	return "", false
}

func (h *Handler) writeLogoutConfirm(w http.ResponseWriter, r *http.Request, req logoutRequest) {
	token, err := h.randomLogoutCSRF()
	if err != nil {
		h.log("logout confirmation failed")
		writeLogoutError(w)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     logoutCSRFCookieName,
		Value:    token,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})
	fields := make([]logoutConfirmField, 0, 4)
	if req.hasHint {
		fields = append(fields, logoutConfirmField{Name: "id_token_hint", Value: req.hint})
	}
	if req.hasClientID {
		fields = append(fields, logoutConfirmField{Name: "client_id", Value: req.clientID})
	}
	if req.hasPostLogout {
		fields = append(fields, logoutConfirmField{Name: "post_logout_redirect_uri", Value: req.postLogoutURI})
	}
	if req.hasState {
		fields = append(fields, logoutConfirmField{Name: "state", Value: req.state})
	}
	action := logoutPath
	if prefix := issuerPath(h.issuer); prefix != "" {
		action = prefix + logoutPath
	}
	setLogoutHeaders(w, true)
	if target, ok := h.logoutRedirectTarget(r, req); ok {
		w.Header().Set("Content-Security-Policy", logoutConfirmCSP(target))
	}
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = logoutConfirmTemplate.Execute(w, logoutConfirmData{
		Action: action,
		CSRF:   token,
		Fields: fields,
	})
}

func logoutConfirmCSP(target string) string {
	origin := redirectOrigin(target)
	if origin == "" {
		return logoutFormCSP
	}
	return "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' " + origin
}

func redirectOrigin(target string) string {
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	if clients.ValidateRedirectURI(target) != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func (h *Handler) logoutCSRFValid(r *http.Request, presented string) bool {
	if presented == "" || !logoutOriginOK(r, h.issuer) {
		return false
	}
	cookie, err := r.Cookie(logoutCSRFCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(presented)) != 1 {
		return false
	}
	return true
}

func logoutOriginOK(r *http.Request, issuer string) bool {
	want, err := url.Parse(issuer)
	if err != nil || want.Scheme == "" || want.Host == "" {
		return false
	}
	got := strings.TrimSpace(r.Header.Get("Origin"))
	if strings.EqualFold(got, "null") {
		return true
	}
	if got == "" {
		got = strings.TrimSpace(r.Header.Get("Referer"))
	}
	if got == "" || strings.EqualFold(got, "null") {
		return false
	}
	u, err := url.Parse(got)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Scheme, want.Scheme) && strings.EqualFold(u.Host, want.Host)
}

func (h *Handler) randomLogoutCSRF() (string, error) {
	buf := make([]byte, logoutCSRFBytes)
	if _, err := h.randRead(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func writeLogoutRedirect(w http.ResponseWriter, redirectURI string, params url.Values, status int) {
	if clients.ValidateRedirectURI(redirectURI) != nil {
		writeSignedOutPage(w)
		return
	}
	target, ok := rebuiltRedirect(redirectURI, params)
	if !ok || clients.ValidateRedirectURI(target) != nil {
		writeSignedOutPage(w)
		return
	}
	setLogoutHeaders(w, false)
	if status == http.StatusSeeOther {
		w.Header().Set("Content-Security-Policy", logoutRedirectCSP(target))
	}
	w.Header().Set("Location", target)
	w.WriteHeader(status)
}

func logoutRedirectCSP(target string) string {
	origin := redirectOrigin(target)
	if origin == "" {
		return errorPageCSP
	}
	return "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' " + origin
}

func writeSignedOutPage(w http.ResponseWriter) {
	setLogoutHeaders(w, false)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = signedOutPageTemplate.Execute(w, nil)
}

func writeLogoutError(w http.ResponseWriter) {
	setLogoutHeaders(w, false)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_ = signedOutPageTemplate.Execute(w, nil)
}

func setLogoutHeaders(w http.ResponseWriter, form bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	if form {
		w.Header().Set("Content-Security-Policy", logoutFormCSP)
	} else {
		w.Header().Set("Content-Security-Policy", errorPageCSP)
	}
	if form {
		w.Header().Set("Referrer-Policy", "same-origin")
	} else {
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
}

func clearLogoutCookies(w http.ResponseWriter) {
	expired := time.Unix(0, 0).UTC()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   0,
		Expires:  expired,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     logoutCSRFCookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   0,
		Expires:  expired,
	})
}
