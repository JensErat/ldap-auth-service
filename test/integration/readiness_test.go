//go:build integration

// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"net/http"
	"testing"
	"time"
)

// TestReadiness covers the /readyz transition when the directory goes away.
// The "reachable" case needs the real LDAP client and is skipped today.
func TestReadiness(t *testing.T) {
	nw := newNetwork(t)
	fixture := startLDAP(t, nw)
	auth := startAuth(t, authOptions{network: nw, certs: &fixture.certs})
	public := containerURL(t, auth, "8080/tcp")

	t.Run("ldap reachable", func(t *testing.T) {
		requireRealLDAP(t)
		requireEventuallyStatus(t, public+"/readyz", http.StatusOK, 15*time.Second)
	})

	t.Run("ldap stopped", func(t *testing.T) {
		stopContainer(t, fixture.container)
		requireEventuallyStatus(t, public+"/readyz", http.StatusServiceUnavailable, 15*time.Second)
	})
}

// TestAuthUnavailableWhenLDAPIsDown asserts the forward-auth decision fails
// closed with 503 when the directory is unreachable.
func TestAuthUnavailableWhenLDAPIsDown(t *testing.T) {
	nw := newNetwork(t)
	fixture := startLDAP(t, nw)
	auth := startAuth(t, authOptions{network: nw, certs: &fixture.certs})
	public := containerURL(t, auth, "8080/tcp")

	stopContainer(t, fixture.container)

	resp := getWithBasicAuth(t, public+"/auth", "alice", "alicepassword")
	requireStatus(t, resp, http.StatusServiceUnavailable)
	if retryAfter := resp.Header.Get("Retry-After"); retryAfter != "" && retryAfter != "5" {
		t.Errorf("Retry-After = %q, want 5 or empty", retryAfter)
	}
}
