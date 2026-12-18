// SPDX-License-Identifier: Apache-2.0

// Command ldap-auth-service authenticates HTTP Basic credentials against LDAP
// for reverse proxies using forward authentication.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/JensErat/ldap-auth-service/internal/config"
	"github.com/JensErat/ldap-auth-service/internal/httpapi"
	"github.com/JensErat/ldap-auth-service/internal/ldap"
	"github.com/JensErat/ldap-auth-service/internal/logging"
	"github.com/JensErat/ldap-auth-service/internal/metrics"
	"github.com/JensErat/ldap-auth-service/internal/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	command := "serve"
	if len(args) > 0 {
		command = args[0]
	}

	switch command {
	case "serve":
		return serve()
	case "check-config":
		_, err := config.Load()
		return err
	case "healthcheck":
		return healthcheck()
	case "version":
		fmt.Println(version.String())
		return nil
	default:
		return fmt.Errorf("unknown command %q (want serve, check-config, healthcheck or version)", command)
	}
}

func serve() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	logger, err := logging.New(cfg.LogLevel, cfg.LogFormat, os.Stdout)
	if err != nil {
		return err
	}

	if cfg.LDAP.InsecureSkipVerify {
		logger.Warn("LDAP TLS certificate verification is disabled", "setting", "LDAP_INSECURE_SKIP_VERIFY")
	}
	if cfg.RateLimitRPS > 0 {
		logger.Warn("in-process rate limiting is not enforced yet; use Traefik rate limiting", "setting", "RATE_LIMIT_RPS")
	}
	if len(cfg.TrustedProxies) > 0 {
		logger.Warn("proxy header handling is not implemented yet; TRUSTED_PROXIES has no effect", "setting", "TRUSTED_PROXIES")
	}

	registry := metrics.NewRegistry()
	m := metrics.New(registry, version.Version, version.Revision, runtime.Version())
	m.SetConfigInfo(
		cfg.LDAP.UsesTLS(),
		cfg.LDAP.StartTLS,
		cfg.LDAP.InsecureSkipVerify,
		cfg.LDAP.AuthorizationFilter != "",
	)

	authenticator, err := ldap.NewClient(cfg.LDAP, m, logger)
	if err != nil {
		return err
	}
	defer authenticator.Close()
	server := httpapi.NewServer(cfg, authenticator, m, metrics.Handler(registry), logger)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	errCh := make(chan error, 2)
	go func() {
		logger.Info("http server listening", "addr", cfg.ListenAddr)
		errCh <- httpServer.ListenAndServe()
	}()

	var metricsServer *http.Server
	if cfg.MetricsAddr != "" {
		metricsServer = &http.Server{
			Addr:              cfg.MetricsAddr,
			Handler:           server.AdminHandler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			logger.Info("metrics server listening", "addr", cfg.MetricsAddr)
			errCh <- metricsServer.ListenAndServe()
		}()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()

	var shutdownErr error
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		shutdownErr = errors.Join(shutdownErr, err)
	}
	if metricsServer != nil {
		if err := metricsServer.Shutdown(shutdownCtx); err != nil {
			shutdownErr = errors.Join(shutdownErr, err)
		}
	}
	return shutdownErr
}

//nolint:gosec // HEALTHCHECK_URL is operator-controlled and only used for a local liveness probe.
func healthcheck() error {
	url := os.Getenv("HEALTHCHECK_URL")
	if url == "" {
		url = "http://127.0.0.1:8080/healthz"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check returned %s", resp.Status)
	}
	return nil
}
