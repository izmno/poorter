// Package web renders browser pages from one template set and sets the
// security headers those pages share.
package web

import (
	"embed"
	"html/template"
	"net/http"
	"strings"
)

//go:embed templates/*.html
var templateFS embed.FS

var pages = template.Must(template.ParseFS(templateFS, "templates/*.html"))

const (
	referrerNoReferrer = "no-referrer"
	referrerSameOrigin = "same-origin"

	authorizationErrorTitle   = "Authorization error"
	authorizationErrorMessage = "The authorization request cannot be completed."
	signInErrorTitle          = "Sign-in error"
	signInErrorMessage        = "The sign-in request cannot be completed."
	signedOutTitle            = "Signed out"
	logoutConfirmTitle        = "Sign out"
)

// Headers describes the Content-Security-Policy form-action value and the
// Referrer-Policy for one browser response.
type Headers struct {
	FormAction     string
	ReferrerPolicy string
}

// ConsentPage is the data shown on the consent page. Every field is escaped
// by html/template when the page is rendered.
type ConsentPage struct {
	Title         string
	ClientName    string
	ClientID      string
	ClientIDHost  string
	RedirectURI   string
	RedirectHost  string
	SelfAsserted  bool
	Scope         string
	Resource      string
	CodeChallenge string
	RequestID     string
	CSRFToken     string
	Action        string
}

// LogoutField is a hidden field copied onto the logout confirmation form.
type LogoutField struct {
	Name  string
	Value string
}

// LogoutConfirmPage is the data shown on the logout confirmation page.
type LogoutConfirmPage struct {
	Title  string
	Action string
	CSRF   string
	Fields []LogoutField
}

type errorPage struct {
	Title   string
	Message string
}

type titledPage struct {
	Title string
}

// CSP returns the Content-Security-Policy used by browser pages.
// formAction is the value of the form-action directive, such as "'none'"
// or "'self' https://app.example.com".
func CSP(formAction string) string {
	if strings.TrimSpace(formAction) == "" {
		formAction = "'none'"
	}
	return "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action " + formAction
}

// SetHeaders writes the security headers shared by browser pages.
func SetHeaders(w http.ResponseWriter, headers Headers) {
	policy := headers.ReferrerPolicy
	if policy == "" {
		policy = referrerNoReferrer
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", CSP(headers.FormAction))
	w.Header().Set("Referrer-Policy", policy)
}

// ErrorHeaders are the headers for an authorization or sign-in error page.
func ErrorHeaders() Headers {
	return Headers{FormAction: "'none'", ReferrerPolicy: referrerNoReferrer}
}

// ConsentErrorHeaders are the headers for a consent error page.
func ConsentErrorHeaders() Headers {
	return Headers{FormAction: "'self'", ReferrerPolicy: referrerNoReferrer}
}

// ConsentPageHeaders are the headers for the consent form. redirectOrigin
// is the already validated origin of the stored redirect URI.
func ConsentPageHeaders(redirectOrigin string) Headers {
	return Headers{FormAction: "'self' " + redirectOrigin, ReferrerPolicy: referrerSameOrigin}
}

// SignedOutHeaders are the headers for the signed-out page.
func SignedOutHeaders() Headers {
	return Headers{FormAction: "'none'", ReferrerPolicy: referrerNoReferrer}
}

// LogoutConfirmHeaders are the headers for the logout confirmation form.
// redirectOrigin is empty when no validated post-logout origin is available.
func LogoutConfirmHeaders(redirectOrigin string) Headers {
	action := "'self'"
	if redirectOrigin != "" {
		action = "'self' " + redirectOrigin
	}
	return Headers{FormAction: action, ReferrerPolicy: referrerSameOrigin}
}

// LogoutRedirectHeaders are the headers for a confirmed logout redirect.
func LogoutRedirectHeaders(redirectOrigin string) Headers {
	if redirectOrigin == "" {
		return ErrorHeaders()
	}
	return Headers{FormAction: "'self' " + redirectOrigin, ReferrerPolicy: referrerNoReferrer}
}

// WriteConsent renders the consent page.
func WriteConsent(w http.ResponseWriter, status int, page ConsentPage) {
	if page.Title == "" {
		page.Title = "Authorize " + page.ClientName
	}
	writePage(w, status, "consent", page)
}

// WriteAuthorizationError renders the authorization error page.
func WriteAuthorizationError(w http.ResponseWriter, status int) {
	writePage(w, status, "error", errorPage{Title: authorizationErrorTitle, Message: authorizationErrorMessage})
}

// WriteSignInError renders the upstream sign-in error page.
func WriteSignInError(w http.ResponseWriter, status int) {
	writePage(w, status, "error", errorPage{Title: signInErrorTitle, Message: signInErrorMessage})
}

// WriteSignedOut renders the signed-out page.
func WriteSignedOut(w http.ResponseWriter, status int) {
	writePage(w, status, "signed-out", titledPage{Title: signedOutTitle})
}

// WriteLogoutConfirm renders the logout confirmation page.
func WriteLogoutConfirm(w http.ResponseWriter, status int, page LogoutConfirmPage) {
	if page.Title == "" {
		page.Title = logoutConfirmTitle
	}
	writePage(w, status, "logout-confirm", page)
}

func writePage(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = pages.ExecuteTemplate(w, name, data)
}
