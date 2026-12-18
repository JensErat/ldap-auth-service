//go:build integration

// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestLDAPSecurityCases exercises the credential edge cases against the real
// directory. They exercise the real LDAP client.
func TestLDAPSecurityCases(t *testing.T) {
	nw := newNetwork(t)
	fixture := startLDAP(t, nw)
	auth := startAuth(t, authOptions{network: nw, certs: &fixture.certs})
	public := containerURL(t, auth, "8080/tcp")

	t.Run("wrong password is 401", func(t *testing.T) {

		resp := getWithBasicAuth(t, public+"/auth", "alice", "wrong-password")
		requireStatus(t, resp, http.StatusUnauthorized)
	})

	t.Run("valid user outside the vpn group is 403", func(t *testing.T) {

		resp := getWithBasicAuth(t, public+"/auth", "bob", "bobpassword")
		requireStatus(t, resp, http.StatusForbidden)
	})

	t.Run("wrong password with authorization filter is 401 not 403", func(t *testing.T) {

		resp := getWithBasicAuth(t, public+"/auth", "bob", "wrong-password")
		requireStatus(t, resp, http.StatusUnauthorized)
	})

	t.Run("empty password sends no bind request", func(t *testing.T) {

		const userBind = `BIND dn="uid=alice,`
		before := strings.Count(containerLogs(t, fixture.container), userBind)

		resp := getWithBasicAuth(t, public+"/auth", "alice", "")
		requireStatus(t, resp, http.StatusUnauthorized)

		// Give the container log a moment to flush before recounting.
		time.Sleep(500 * time.Millisecond)
		if after := strings.Count(containerLogs(t, fixture.container), userBind); after != before {
			t.Fatalf("bind requests for alice: before=%d after=%d, want no new bind", before, after)
		}
	})

	t.Run("injection username does not broaden the search", func(t *testing.T) {

		for _, username := range []string{"*", "alice)(uid=*", "admin)(&", `\`} {
			resp := getWithBasicAuth(t, public+"/auth", username, "whatever")
			requireStatus(t, resp, http.StatusUnauthorized)
		}

		logs := containerLogs(t, fixture.container)
		for _, broadened := range []string{`filter="(uid=*)`, `filter="(uid=alice)(uid=*)`} {
			if strings.Contains(logs, broadened) {
				t.Fatalf("slapd log contains a broadened search %q:\n%s", broadened, logs)
			}
		}
	})

	t.Run("invalid utf-8 is 401", func(t *testing.T) {

		resp := getWithAuthorization(t, public+"/auth", rawBasicAuthorization("\xff:secret"))
		requireStatus(t, resp, http.StatusUnauthorized)
	})

	t.Run("logs and metrics do not leak secrets", func(t *testing.T) {
		// Generate successful and failed attempts at debug log level.
		getWithBasicAuth(t, public+"/auth", "alice", "alicepassword")
		getWithBasicAuth(t, public+"/auth", "alice", "wrong-password")
		getWithBasicAuth(t, public+"/auth", "bob", "bobpassword")

		logs := containerLogs(t, auth)
		for _, secret := range []string{"alicepassword", "bobpassword", "wrong-password", "Authorization", "Bearer"} {
			if strings.Contains(logs, secret) {
				t.Errorf("service logs contain %q:\n%s", secret, logs)
			}
		}

		metricsBody := readBody(t, get(t, containerURL(t, auth, "9090/tcp")+"/metrics"))
		for _, username := range []string{"alice", "bob"} {
			if strings.Contains(metricsBody, username) {
				t.Errorf("metrics contain the username %q", username)
			}
		}
	})
}
