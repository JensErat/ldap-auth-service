// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/JensErat/ldap-auth-service/internal/ldap"
	"github.com/JensErat/ldap-auth-service/internal/metrics"
)

const (
	maxBasicHeader = 8 << 10
	maxUsername    = 256
	maxPassword    = 1024
)

func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	result := metrics.ResultBadRequest

	s.metrics.Inflight.Inc()
	defer s.metrics.Inflight.Dec()
	defer func() {
		s.metrics.ObserveAuth(result, time.Since(start))
		if out := outcomeFromContext(r.Context()); out != nil {
			out.result = result
		}
	}()

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	username, password, ok := credentials(r)
	if !ok {
		s.unauthorized(w)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.LDAP.RequestTimeout)
	defer cancel()

	user, err := s.authenticator.Authenticate(ctx, username, password)
	if err != nil {
		switch {
		case errors.Is(err, ldap.ErrInvalidCredentials):
			result = metrics.ResultDeniedCredentials
			s.unauthorized(w)
		case errors.Is(err, ldap.ErrNotAuthorized):
			result = metrics.ResultDeniedAuthorization
			http.Error(w, "Forbidden", http.StatusForbidden)
		case errors.Is(err, ldap.ErrUnavailable):
			result = metrics.ResultLDAPUnavailable
			w.Header().Set("Retry-After", "5")
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		default:
			result = metrics.ResultInternalError
			s.logger.ErrorContext(r.Context(), "authentication failed",
				"reason", "internal error",
				"request_id", requestIDFromContext(r.Context()),
			)
			s.logger.DebugContext(r.Context(), "authentication error detail",
				"error", err,
				"request_id", requestIDFromContext(r.Context()),
			)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		}
		return
	}

	result = metrics.ResultOK
	if value, ok := sanitizeHeaderValue(user.Username); ok {
		w.Header().Set("X-Auth-User", value)
	}
	if value, ok := sanitizeHeaderValue(user.FullName); ok {
		w.Header().Set("X-Auth-Name", value)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf("Basic realm=%q, charset=\"UTF-8\"", s.cfg.AuthRealm))
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
}

func credentials(r *http.Request) (username, password string, ok bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", "", false
	}
	header := values[0]
	if len(header) > maxBasicHeader {
		return "", "", false
	}
	username, password, ok = parseBasic(header)
	if !ok || !validUsername(username) || !validPassword(password) {
		return "", "", false
	}
	return username, password, true
}

func parseBasic(header string) (username, password string, ok bool) {
	const prefix = "Basic "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	username, password, ok = strings.Cut(string(decoded), ":")
	if !ok {
		return "", "", false
	}
	return username, password, true
}

func validUsername(username string) bool {
	if username == "" || len(username) > maxUsername || !utf8.ValidString(username) {
		return false
	}
	if strings.TrimSpace(username) == "" {
		return false
	}
	for _, r := range username {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validPassword(password string) bool {
	if password == "" || len(password) > maxPassword || !utf8.ValidString(password) {
		return false
	}
	return !strings.ContainsRune(password, 0)
}
