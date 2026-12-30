package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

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
	handler := newServeHandler(protocolHandler(cfg, db), db, cfg.Keys.MasterKey, newMetrics())
	server := newHTTPServer(addr, handler)

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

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

func protocolHandler(cfg *Config, db *store.SQLStore) http.Handler {
	oidcHandler := oidc.New(oidc.Options{
		Issuer: cfg.Issuer,
		Keys:   db,
	})
	oauthHandler := oauth.New(oauth.Options{
		Issuer:  cfg.Issuer,
		Clients: cfg.Resolver,
		Codes:   db,
	})
	mux := http.NewServeMux()
	mux.Handle("/authorize", oauthHandler)
	mux.Handle("/", oidcHandler)
	if prefix := issuerMountPath(cfg.Issuer); prefix != "" {
		mux.Handle(prefix+"/authorize", oauthHandler)
	}
	return mux
}

func issuerMountPath(issuer string) string {
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	if issuer == "" {
		return ""
	}
	const marker = "://"
	i := strings.Index(issuer, marker)
	if i < 0 {
		return ""
	}
	rest := issuer[i+len(marker):]
	slash := strings.Index(rest, "/")
	if slash < 0 {
		return ""
	}
	path := strings.TrimSuffix(rest[slash:], "/")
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
