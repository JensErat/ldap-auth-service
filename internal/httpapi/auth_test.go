// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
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
	user        ldap.User
	err         error
	calls       int
	gotUsername string
	gotPassword string
}

func (f *fakeAuthenticator) Authenticate(_ context.Context, username, password string) (ldap.User, error) {
	f.calls++
	f.gotUsername = username
	f.gotPassword = password
	return f.user, f.err
}

func (f *fakeAuthenticator) Ready(context.Context) error {
	return f.err
}

func newTestServer(t *testing.T, authenticator ldap.Authenticator) *Server {
	t.Helper()
	return newTestServerWithLogger(t, authenticator, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func newTestServerWithLogger(t *testing.T, authenticator ldap.Authenticator, logger *slog.Logger) *Server {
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
		logger,
	)
}

func basic(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

func doAuth(s *Server, header string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/auth", nil)
	if header != "" {
		req.Header.Set("Authorization", header)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestAuthMissingCredentials(t *testing.T) {
	s := newTestServer(t, &fakeAuthenticator{})
	rec := doAuth(s, "")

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
			name:       "blank username",
			auth:       &fakeAuthenticator{},
			header:     basic("   ", "secret"),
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
		{
			name:       "invalid utf8 username",
			auth:       &fakeAuthenticator{},
			header:     "Basic " + base64.StdEncoding.EncodeToString([]byte{0xff, ':', 'x'}),
			wantStatus: http.StatusUnauthorized,
			wantCalls:  0,
		},
		{
			name:       "oversized username",
			auth:       &fakeAuthenticator{},
			header:     basic(strings.Repeat("a", maxUsername+1), "secret"),
			wantStatus: http.StatusUnauthorized,
			wantCalls:  0,
		},
		{
			name:       "oversized password",
			auth:       &fakeAuthenticator{},
			header:     basic("alice", strings.Repeat("p", maxPassword+1)),
			wantStatus: http.StatusUnauthorized,
			wantCalls:  0,
		},
		{
			name:       "oversized header",
			auth:       &fakeAuthenticator{},
			header:     "Basic " + strings.Repeat("A", maxBasicHeader),
			wantStatus: http.StatusUnauthorized,
			wantCalls:  0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestServer(t, tt.auth)
			rec := doAuth(s, tt.header)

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

func TestAuthPasswordWithColons(t *testing.T) {
	auth := &fakeAuthenticator{user: ldap.User{Username: "alice"}}
	s := newTestServer(t, auth)

	rec := doAuth(s, basic("alice", "pa:ss:word"))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if auth.gotUsername != "alice" || auth.gotPassword != "pa:ss:word" {
		t.Errorf("authenticator got %q/%q, want alice/pa:ss:word", auth.gotUsername, auth.gotPassword)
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
	rec := doAuth(s, basic("alice", "secret"))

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

func TestHealthz(t *testing.T) {
	s := newTestServer(t, &fakeAuthenticator{})
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if body := rec.Body.String(); !strings.Contains(body, "ok") {
		t.Errorf("body = %q, want ok", body)
	}
}

func TestReady(t *testing.T) {
	s := newTestServer(t, &fakeAuthenticator{})
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()

	s.Handler().ServeHTTP(rec, req)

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

func TestAuthDoesNotLogSecretsAtInfo(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	s := newTestServerWithLogger(t, &fakeAuthenticator{
		err: fmt.Errorf("server said %q: %w", "s3cret-detail", ldap.ErrAmbiguousUser),
	}, logger)

	doAuth(s, basic("alice", "correct horse battery staple"))

	for _, secret := range []string{"s3cret-detail", "correct horse battery staple"} {
		if strings.Contains(buf.String(), secret) {
			t.Errorf("log output contains %q:\n%s", secret, buf.String())
		}
	}
}

func TestAccessLogIncludesResult(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	s := newTestServerWithLogger(t, &fakeAuthenticator{user: ldap.User{Username: "alice"}}, logger)

	doAuth(s, basic("alice", "secret"))

	if !strings.Contains(buf.String(), "result=ok") {
		t.Errorf("access log lacks result:\n%s", buf.String())
	}
}
