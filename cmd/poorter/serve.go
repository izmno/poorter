package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/connectors"
	"github.com/izmno/poorter/internal/consent"
	"github.com/izmno/poorter/internal/keys"
	"github.com/izmno/poorter/internal/oauth"
	"github.com/izmno/poorter/internal/oidc"
	"github.com/izmno/poorter/internal/store"
)

const (
	defaultListen       = "127.0.0.1:8080"
	readHeaderTimeout   = 5 * time.Second
	readTimeout         = 15 * time.Second
	writeTimeout        = 15 * time.Second
	idleTimeout         = 60 * time.Second
	maxHeaderBytes      = 16 << 10
	shutdownTimeout     = 15 * time.Second
	errNoSigningKey     = "no signing key exists"
	errCannotDecryptKey = "cannot decrypt signing key"
)

func runServe(args []string, stdout, stderr io.Writer, lookup envLookup) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the YAML config file")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "serve: unexpected argument")
		return 1
	}
	if *configPath == "" {
		_, _ = fmt.Fprintln(stderr, "serve: missing --config")
		return 1
	}
	cfg, err := LoadConfig(*configPath, lookup)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if cfg.Store.Driver == "" {
		_, _ = fmt.Fprintln(stderr, "serve: missing required key \"store.driver\"")
		return 1
	}
	if cfg.Store.DSNEnv == "" || cfg.Store.DSN == "" {
		_, _ = fmt.Fprintln(stderr, "serve: missing required key \"store.dsn_env\"")
		return 1
	}

	ctx := context.Background()
	db, err := store.Open(ctx, cfg.Store.Driver, cfg.Store.DSN)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "serve: "+err.Error())
		return 1
	}
	defer func() { _ = db.Close() }()

	if err := verifySigningKeys(ctx, db, cfg.Keys.MasterKey); err != nil {
		_, _ = fmt.Fprintln(stderr, "serve: "+err.Error())
		return 1
	}

	addr := cfg.Listen
	if addr == "" {
		addr = defaultListen
	}
	metrics := newMetrics()
	protocol, resolver, err := protocolHandler(cfg, db, metrics)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "serve: cannot register protocol endpoint")
		return 1
	}
	handler := newServeHandler(protocol, db, cfg.Keys.MasterKey, metrics)
	server := newHTTPServer(addr, handler)

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go resolver.RunCleanup(sigCtx)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "serve: cannot listen")
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "listening on %s\n", ln.Addr().String())

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Serve(ln)
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			_, _ = fmt.Fprintln(stderr, "serve: server stopped")
			return 1
		}
		return 0
	case <-sigCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_, _ = fmt.Fprintln(stderr, "serve: shutdown failed")
			return 1
		}
		err := <-errCh
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			_, _ = fmt.Fprintln(stderr, "serve: server stopped")
			return 1
		}
		return 0
	}
}

type userProfiles struct {
	db *store.SQLStore
}

func (u userProfiles) LookupUser(ctx context.Context, sub string) (oidc.UserProfile, error) {
	claims, err := u.db.LookupUserClaims(ctx, sub)
	if err != nil {
		return oidc.UserProfile{}, err
	}
	return oidc.UserProfile{
		Name:          claims.Name,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
	}, nil
}

func protocolHandler(cfg *Config, db *store.SQLStore, metrics *Metrics) (http.Handler, *clients.Resolver, error) {
	oidcHandler := oidc.New(oidc.Options{
		Issuer:           cfg.Issuer,
		Audience:         cfg.Audience,
		AllowedAudiences: cfg.AllowedResources,
		Keys:             db,
		Tokens:           db,
		Users:            userProfiles{db: db},
		CORSOrigins:      cfg.CORS.AllowedOrigins,
	})
	masterKey, err := keys.ParseMasterKey(cfg.Keys.MasterKey)
	if err != nil {
		return nil, nil, err
	}
	defer keys.Zero(masterKey)
	resolver, err := clients.NewResolver(clients.ResolverOptions{
		Static:     cfg.Registry,
		Policy:     cfg.CIMD,
		Registered: db,
		DCR:        cfg.DCR,
	})
	if err != nil {
		return nil, nil, err
	}
	oauthOpts := oauth.Options{
		Issuer:                  cfg.Issuer,
		Audience:                cfg.Audience,
		AllowedResources:        cfg.AllowedResources,
		Clients:                 resolver,
		Codes:                   db,
		Tokens:                  db,
		Users:                   db,
		IssueGuard:              db,
		Keys:                    db,
		Signer:                  keys.NewSigner(db, masterKey),
		AccessTokenLifetime:     cfg.AccessTokenLifetime,
		RefreshIdleLifetime:     cfg.RefreshIdleLifetime,
		RefreshAbsoluteLifetime: cfg.RefreshAbsoluteLifetime,
		TokenRateLimit:          cfg.Limits.Rate.Token,
		AuthorizeRateLimit:      cfg.Limits.Rate.Authorize,
		RevokeRateLimit:         cfg.Limits.Rate.Revoke,
		AuthorizeBodyLimit:      int64(cfg.Limits.Body.Authorize),
		TokenBodyLimit:          int64(cfg.Limits.Body.Token),
		RevokeBodyLimit:         int64(cfg.Limits.Body.Revoke),
		TrustedProxies:          cfg.TrustedProxies,
		Refresh:                 db,
		OnRefreshReuse:          metrics.IncRefreshReuseDetections,
		Sessions:                db,
		SessionIdleLifetime:     cfg.SessionIdleLifetime,
		SessionAbsoluteLifetime: cfg.SessionAbsoluteLifetime,
	}
	consentHandler := consent.New(consent.Options{
		Issuer:                  cfg.Issuer,
		Requests:                db,
		Sessions:                db,
		Users:                   db,
		Clients:                 resolver,
		Fingerprints:            db,
		SessionIdleLifetime:     cfg.SessionIdleLifetime,
		SessionAbsoluteLifetime: cfg.SessionAbsoluteLifetime,
		RateLimit:               cfg.Limits.Rate.Consent,
		BodyLimit:               int64(cfg.Limits.Body.Consent),
		TrustedProxies:          cfg.TrustedProxies,
	})
	oauthOpts.StartConsent = consentHandler.StartConsent
	var connHandler *connectors.Handler
	if len(cfg.Connectors) > 0 {
		list := make([]connectors.Config, 0, len(cfg.Connectors))
		for _, item := range cfg.Connectors {
			list = append(list, connectors.Config{
				Name:         item.Name,
				Type:         item.Type,
				Issuer:       item.Issuer,
				ClientID:     item.ClientID,
				ClientSecret: item.ClientSecret,
				Scopes:       item.Scopes,
				SubjectClaim: item.SubjectClaim,
				EmailClaim:   item.EmailClaim,
				NameClaim:    item.NameClaim,
				TrustEmail:   item.TrustEmail,
			})
		}
		built, err := connectors.New(connectors.Options{
			Issuer:                  cfg.Issuer,
			Connectors:              list,
			States:                  db,
			Accounts:                db,
			SignupPolicy:            cfg.Signup.Policy,
			AllowedEmails:           cfg.Signup.AllowedEmails,
			AllowedDomains:          cfg.Signup.AllowedDomains,
			Sessions:                db,
			SessionIdleLifetime:     cfg.SessionIdleLifetime,
			SessionAbsoluteLifetime: cfg.SessionAbsoluteLifetime,
			RateLimit:               cfg.Limits.Rate.Callback,
			BodyLimit:               int64(cfg.Limits.Body.Callback),
			TrustedProxies:          cfg.TrustedProxies,
		})
		if err != nil {
			return nil, nil, err
		}
		connHandler = built
		oauthOpts.BeginSignIn = built.BeginSignIn
	}
	oauthHandler := oauth.New(oauthOpts)
	consentHandler.SetFinisher(oauthHandler)
	if connHandler != nil {
		connHandler.SetCompleter(oauthHandler)
	}
	if err := oidcHandler.Register(oidc.Endpoint{
		Kind:          oidc.Authorization,
		Path:          "/authorize",
		Handler:       oauthHandler,
		ResponseTypes: []string{"code"},
	}); err != nil {
		return nil, nil, err
	}
	if err := oidcHandler.Register(oidc.Endpoint{
		Kind:        oidc.Token,
		Path:        "/token",
		Handler:     oauthHandler,
		GrantTypes:  []string{"authorization_code", "refresh_token"},
		AuthMethods: []string{"none", "client_secret_basic", "client_secret_post"},
	}); err != nil {
		return nil, nil, err
	}
	if err := oidcHandler.Register(oidc.Endpoint{
		Kind:    oidc.Revocation,
		Path:    "/revoke",
		Handler: oauthHandler,
	}); err != nil {
		return nil, nil, err
	}
	if err := oidcHandler.Register(oidc.Endpoint{
		Kind:    oidc.Userinfo,
		Path:    "/userinfo",
		Handler: oidcHandler.UserinfoHandler(),
	}); err != nil {
		return nil, nil, err
	}
	if err := oidcHandler.Register(oidc.Endpoint{
		Kind:    oidc.EndSession,
		Path:    "/logout",
		Handler: oauthHandler,
	}); err != nil {
		return nil, nil, err
	}
	registerHandler := clients.NewRegistrationHandler(clients.RegistrationOptions{
		Policy:     cfg.DCR,
		Store:      db,
		OnRegister: metrics.IncDCRRegistrations,
	})
	if cfg.DCR.Enabled {
		if err := oidcHandler.Register(oidc.Endpoint{
			Kind:    oidc.Registration,
			Path:    "/register",
			Handler: registerHandler,
		}); err != nil {
			return nil, nil, err
		}
	}
	if connHandler == nil {
		return mountConsent(cfg.Issuer, oidcHandler, consentHandler, nil), resolver, nil
	}
	return mountConsent(cfg.Issuer, oidcHandler, consentHandler, connHandler), resolver, nil
}

func mountConsent(issuer string, protocol, consentHandler, callbacks http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/consent", consentHandler)
	if callbacks != nil {
		mux.Handle("/callback/", callbacks)
	}
	if prefix := issuerMountPath(issuer); prefix != "" {
		mux.Handle(prefix+"/consent", consentHandler)
		if callbacks != nil {
			mux.Handle(prefix+"/callback/", callbacks)
		}
	}
	mux.Handle("/", protocol)
	return mux
}

func issuerMountPath(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil {
		return ""
	}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	if path == "" || path == "/" {
		return ""
	}
	return path
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

func verifySigningKeys(ctx context.Context, db *store.SQLStore, encodedMaster string) error {
	stored, err := db.ListSigningKeys(ctx)
	if err != nil {
		return fmt.Errorf("cannot read signing keys")
	}
	if len(stored) == 0 {
		return errors.New(errNoSigningKey)
	}
	masterKey, err := keys.ParseMasterKey(encodedMaster)
	if err != nil {
		return fmt.Errorf("master key is not valid")
	}
	defer keys.Zero(masterKey)

	active := false
	for _, key := range stored {
		if err := keys.InspectPrivateKey(masterKey, key.Kid, key.PrivateKey, key.Alg); err != nil {
			return errors.New(errCannotDecryptKey)
		}
		if key.Signing {
			active = true
		}
	}
	if !active {
		return errors.New(errNoSigningKey)
	}
	return nil
}
