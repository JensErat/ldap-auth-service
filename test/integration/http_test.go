//go:build integration

// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"net/http"
	"strings"
	"testing"
)

// TestHTTPSurface covers the HTTP contract that does not depend on a working
// LDAP client: probes, listener separation and request validation.
func TestHTTPSurface(t *testing.T) {
	nw := newNetwork(t)
	auth := startAuth(t, authOptions{
		network: nw,
		env: map[string]string{
			// Nothing listens there; the placeholder and the real client
			// both fail readiness, and request validation never dials.
			"LDAP_URL":             "ldap://127.0.0.1:389",
			"LDAP_ALLOW_PLAINTEXT": "true",
		},
	})
	public := containerURL(t, auth, "8080/tcp")
	admin := containerURL(t, auth, "9090/tcp")

	t.Run("healthz", func(t *testing.T) {
		resp := get(t, public+"/healthz")
		requireStatus(t, resp, http.StatusOK)
		if body := readBody(t, resp); body != "ok\n" {
			t.Fatalf("body = %q, want %q", body, "ok\n")
		}
	})

	t.Run("metrics only on the admin listener", func(t *testing.T) {
		resp := get(t, admin+"/metrics")
		requireStatus(t, resp, http.StatusOK)
		if body := readBody(t, resp); !strings.Contains(body, "ldap_auth_build_info") {
			t.Fatalf("admin /metrics does not expose ldap_auth_build_info:\n%s", body)
		}

		resp = get(t, public+"/metrics")
		requireStatus(t, resp, http.StatusNotFound)
	})

	t.Run("unknown path", func(t *testing.T) {
		resp := get(t, public+"/does-not-exist")
		requireStatus(t, resp, http.StatusNotFound)
	})

	t.Run("readyz without a directory", func(t *testing.T) {
		resp := get(t, public+"/readyz")
		requireStatus(t, resp, http.StatusServiceUnavailable)
	})

	t.Run("auth rejects malformed credentials", func(t *testing.T) {
		cases := []struct {
			name    string
			headers []string
		}{
			{name: "missing"},
			{name: "empty", headers: []string{""}},
			{name: "bearer", headers: []string{"Bearer token"}},
			{name: "digest", headers: []string{`Digest username="alice"`}},
			{name: "basic without value", headers: []string{"Basic"}},
			{name: "malformed base64", headers: []string{"Basic !!!"}},
			{name: "no colon", headers: []string{rawBasicAuthorization("alice")}},
			{name: "empty username", headers: []string{basicAuthorization("", "secret")}},
			{name: "blank username", headers: []string{basicAuthorization("   ", "secret")}},
			{name: "empty password", headers: []string{basicAuthorization("alice", "")}},
			{name: "nul in password", headers: []string{basicAuthorization("alice", "pa\x00ss")}},
			{name: "control characters in username", headers: []string{basicAuthorization("ali\r\nce", "secret")}},
			{name: "invalid utf-8 username", headers: []string{basicAuthorization("\xff", "secret")}},
			{name: "oversized header", headers: []string{"Basic " + strings.Repeat("A", 9<<10)}},
			{name: "duplicate header", headers: []string{
				basicAuthorization("alice", "alicepassword"),
				basicAuthorization("alice", "alicepassword"),
			}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, public+"/auth", nil)
				if err != nil {
					t.Fatalf("building request: %v", err)
				}
				for _, header := range tc.headers {
					req.Header.Add("Authorization", header)
				}
				resp := doRequest(t, req)
				requireStatus(t, resp, http.StatusUnauthorized)

				challenge := resp.Header.Get("WWW-Authenticate")
				if !strings.Contains(challenge, `Basic realm="Restricted"`) {
					t.Errorf("WWW-Authenticate = %q, want a Basic challenge for realm Restricted", challenge)
				}
				if !strings.Contains(challenge, `charset="UTF-8"`) {
					t.Errorf("WWW-Authenticate = %q, want charset UTF-8", challenge)
				}
				if cache := resp.Header.Get("Cache-Control"); cache != "no-store" {
					t.Errorf("Cache-Control = %q, want no-store", cache)
				}
			})
		}
	})
}
