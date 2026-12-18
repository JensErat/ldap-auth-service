package httpapi

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/JensErat/ldap-auth-service/internal/config"
	"github.com/JensErat/ldap-auth-service/internal/ldap"
	"github.com/JensErat/ldap-auth-service/internal/metrics"
)

type fakeAuthenticator struct {
	user  ldap.User
	err   error
	calls int
}

func (f *fakeAuthenticator) Authenticate(context.Context, string, string) (ldap.User, error) {
	f.calls++
	return f.user, f.err
}

func (f *fakeAuthenticator) Ready(context.Context) error {
	return f.err
}

func newTestServer(t *testing.T, authenticator ldap.Authenticator) *Server {
	t.Helper()
	registry := prometheus.NewRegistry()
	cfg := config.Config{
		AuthRealm: "Restricted",
		LDAP:      config.LDAPConfig{RequestTimeout: time.Second},
	}
	return NewServer(
		cfg,
		authenticator,
		metrics.New(registry, "test", "test", "go"),
		metrics.Handler(registry),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
}

func basic(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

func TestAuthMissingCredentials(t *testing.T) {
	s := newTestServer(t, &fakeAuthenticator{})
	rec := httptest.NewRecorder()

	s.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/auth", nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if got := rec.Header().Get("WWW-Authenticate"); !strings.HasPrefix(got, `Basic realm="Restricted"`) {
		t.Errorf("WWW-Authenticate = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func TestAuthDecisions(t *testing.T) {
	tests := []struct {
		name       string
		auth       *fakeAuthenticator
		header     string
		wantStatus int
		wantUser   string
		wantCalls  int
	}{
		{
			name:       "success",
			auth:       &fakeAuthenticator{user: ldap.User{Username: "alice", FullName: "Alice"}},
			header:     basic("alice", "secret"),
			wantStatus: http.StatusOK,
			wantUser:   "alice",
			wantCalls:  1,
		},
		{
			name:       "invalid credentials",
			auth:       &fakeAuthenticator{err: ldap.ErrInvalidCredentials},
			header:     basic("alice", "wrong"),
			wantStatus: http.StatusUnauthorized,
			wantCalls:  1,
		},
		{
			name:       "not authorized",
			auth:       &fakeAuthenticator{err: ldap.ErrNotAuthorized},
			header:     basic("alice", "secret"),
			wantStatus: http.StatusForbidden,
			wantCalls:  1,
		},
		{
			name:       "ldap unavailable",
			auth:       &fakeAuthenticator{err: ldap.ErrUnavailable},
			header:     basic("alice", "secret"),
			wantStatus: http.StatusServiceUnavailable,
			wantCalls:  1,
		},
		{
			name:       "internal error",
			auth:       &fakeAuthenticator{err: ldap.ErrAmbiguousUser},
			header:     basic("alice", "secret"),
			wantStatus: http.StatusInternalServerError,
			wantCalls:  1,
		},
		{
			name:       "empty password",
			auth:       &fakeAuthenticator{},
			header:     basic("alice", ""),
			wantStatus: http.StatusUnauthorized,
			wantCalls:  0,
		},
		{
			name:       "empty username",
			auth:       &fakeAuthenticator{},
			header:     basic("", "secret"),
			wantStatus: http.StatusUnauthorized,
			wantCalls:  0,
		},
		{
			name:       "malformed base64",
			auth:       &fakeAuthenticator{},
			header:     "Basic !!!",
			wantStatus: http.StatusUnauthorized,
			wantCalls:  0,
		},
		{
			name:       "unsupported scheme",
			auth:       &fakeAuthenticator{},
			header:     "Bearer token",
			wantStatus: http.StatusUnauthorized,
			wantCalls:  0,
		},
		{
			name:       "control character in username",
			auth:       &fakeAuthenticator{},
			header:     basic("ali\nce", "secret"),
			wantStatus: http.StatusUnauthorized,
			wantCalls:  0,
		},
		{
			name:       "nul in password",
			auth:       &fakeAuthenticator{},
			header:     basic("alice", "sec\x00ret"),
			wantStatus: http.StatusUnauthorized,
			wantCalls:  0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestServer(t, tt.auth)
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/auth", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			rec := httptest.NewRecorder()

			s.Handler().ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if got := rec.Header().Get("X-Auth-User"); got != tt.wantUser {
				t.Errorf("X-Auth-User = %q, want %q", got, tt.wantUser)
			}
			if tt.auth.calls != tt.wantCalls {
				t.Errorf("authenticator calls = %d, want %d", tt.auth.calls, tt.wantCalls)
			}
		})
	}
}

func TestAuthRejectsDuplicateAuthorizationHeaders(t *testing.T) {
	auth := &fakeAuthenticator{}
	s := newTestServer(t, auth)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/auth", nil)
	req.Header.Add("Authorization", basic("alice", "secret"))
	req.Header.Add("Authorization", basic("bob", "secret"))
	rec := httptest.NewRecorder()

	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if auth.calls != 0 {
		t.Errorf("authenticator calls = %d, want 0", auth.calls)
	}
}

func TestAuthDropsUnsafeFullNameHeader(t *testing.T) {
	s := newTestServer(t, &fakeAuthenticator{
		user: ldap.User{Username: "alice", FullName: "Alice\r\nX-Injected: 1"},
	})
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/auth", nil)
	req.Header.Set("Authorization", basic("alice", "secret"))
	rec := httptest.NewRecorder()

	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get("X-Auth-Name"); got != "" {
		t.Errorf("X-Auth-Name = %q, want empty", got)
	}
	if got := rec.Header().Get("X-Injected"); got != "" {
		t.Errorf("X-Injected = %q, want empty", got)
	}
}

func TestReady(t *testing.T) {
	s := newTestServer(t, &fakeAuthenticator{})
	rec := httptest.NewRecorder()

	s.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil))

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}

	s = newTestServer(t, &fakeAuthenticator{err: ldap.ErrUnavailable})
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
}
