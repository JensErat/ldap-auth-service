//go:build integration

// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"net/http"
	"testing"
)

// TestTLS covers LDAPS/StartTLS trust decisions. They depend on the real LDAP
// client and are skipped today.
func TestTLS(t *testing.T) {
	requireRealLDAP(t)

	nw := newNetwork(t)
	fixture := startLDAP(t, nw)

	t.Run("ldaps with the correct CA", func(t *testing.T) {
		auth := startAuth(t, authOptions{
			network: nw,
			certs:   &fixture.certs,
			env:     map[string]string{"LDAP_URL": "ldaps://ldap:636", "LDAP_STARTTLS": "false"},
		})
		resp := getWithBasicAuth(t, containerURL(t, auth, "8080/tcp")+"/auth", "alice", "alicepassword")
		requireStatus(t, resp, http.StatusOK)
	})

	t.Run("ldaps with the wrong CA", func(t *testing.T) {
		wrongCerts := fixture.certs
		wrongCerts.caFile = fixture.certs.wrongCAFile
		auth := startAuth(t, authOptions{
			network: nw,
			certs:   &wrongCerts,
			env:     map[string]string{"LDAP_URL": "ldaps://ldap:636", "LDAP_STARTTLS": "false"},
		})
		resp := getWithBasicAuth(t, containerURL(t, auth, "8080/tcp")+"/auth", "alice", "alicepassword")
		requireStatus(t, resp, http.StatusServiceUnavailable)
	})

	t.Run("starttls with the correct CA", func(t *testing.T) {
		auth := startAuth(t, authOptions{network: nw, certs: &fixture.certs})
		resp := getWithBasicAuth(t, containerURL(t, auth, "8080/tcp")+"/auth", "alice", "alicepassword")
		requireStatus(t, resp, http.StatusOK)
	})
}
