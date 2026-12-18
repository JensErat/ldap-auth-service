//go:build integration

// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"net/http"
	"strings"
	"testing"
)

// TestForwardAuth is the Traefik end-to-end path: Traefik asks the service,
// copies identity headers back and strips Authorization before whoami.
func TestForwardAuth(t *testing.T) {
	nw := newNetwork(t)
	fixture := startLDAP(t, nw)
	startAuth(t, authOptions{network: nw, certs: &fixture.certs})
	startWhoami(t, nw)
	traefik := startTraefik(t, nw)
	base := containerURL(t, traefik, "80/tcp")

	t.Run("missing credentials are rejected", func(t *testing.T) {
		resp := get(t, base+"/")
		requireStatus(t, resp, http.StatusUnauthorized)
		if challenge := resp.Header.Get("WWW-Authenticate"); !strings.Contains(challenge, "Basic") {
			t.Errorf("WWW-Authenticate = %q, want a Basic challenge", challenge)
		}
	})

	t.Run("valid credentials reach whoami with identity headers", func(t *testing.T) {
		requireRealLDAP(t)

		resp := getWithBasicAuth(t, base+"/", "alice", "alicepassword")
		requireStatus(t, resp, http.StatusOK)
		body := readBody(t, resp)
		for _, want := range []string{"X-Auth-User: alice", "X-Auth-Name: Alice Example"} {
			if !strings.Contains(body, want) {
				t.Errorf("whoami response does not contain %q:\n%s", want, body)
			}
		}
		if strings.Contains(strings.ToLower(body), "authorization:") {
			t.Errorf("Authorization header reached whoami:\n%s", body)
		}
	})

	t.Run("wrong password is rejected", func(t *testing.T) {
		requireRealLDAP(t)

		resp := getWithBasicAuth(t, base+"/", "alice", "wrong-password")
		requireStatus(t, resp, http.StatusUnauthorized)
	})

	t.Run("valid user outside the vpn group is forbidden", func(t *testing.T) {
		requireRealLDAP(t)

		resp := getWithBasicAuth(t, base+"/", "bob", "bobpassword")
		requireStatus(t, resp, http.StatusForbidden)
	})

	t.Run("crlf full name is not forwarded", func(t *testing.T) {
		requireRealLDAP(t)

		resp := getWithBasicAuth(t, base+"/", "crlf", "crlfpassword")
		requireStatus(t, resp, http.StatusOK)
		body := readBody(t, resp)
		if !strings.Contains(body, "X-Auth-User: crlf") {
			t.Errorf("whoami response does not contain X-Auth-User: crlf:\n%s", body)
		}
		if strings.Contains(body, "X-Auth-Name") {
			t.Errorf("CRLF-bearing full name was forwarded as X-Auth-Name:\n%s", body)
		}
	})
}
