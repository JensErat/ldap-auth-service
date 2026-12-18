// SPDX-License-Identifier: Apache-2.0

// Package httpapi implements the forward-auth HTTP interface.
package httpapi

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/JensErat/ldap-auth-service/internal/config"
	"github.com/JensErat/ldap-auth-service/internal/ldap"
	"github.com/JensErat/ldap-auth-service/internal/metrics"
)

// Server serves the forward-auth API.
type Server struct {
	cfg           config.Config
	authenticator ldap.Authenticator
	metrics       *metrics.Metrics
	prometheus    http.Handler
	logger        *slog.Logger
	ready         *readyCache
}

// NewServer wires a server from its dependencies.
func NewServer(
	cfg config.Config,
	authenticator ldap.Authenticator,
	m *metrics.Metrics,
	prometheusHandler http.Handler,
	logger *slog.Logger,
) *Server {
	return &Server{
		cfg:           cfg,
		authenticator: authenticator,
		metrics:       m,
		prometheus:    prometheusHandler,
		logger:        logger,
		ready:         &readyCache{ttl: 5 * time.Second},
	}
}

// Handler returns the public HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/auth", s.handleAuth)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	return s.middleware(mux)
}

// AdminHandler returns the handler for the admin listener.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", s.prometheus)
	return mux
}
