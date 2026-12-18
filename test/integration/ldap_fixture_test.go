//go:build integration

// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// TestLDAPFixture is a self-check of the test directory: seeding, memberOf,
// the CRLF entry and TLS on both LDAPS and StartTLS. It does not involve the
// service.
func TestLDAPFixture(t *testing.T) {
	nw := newNetwork(t)
	fixture := startLDAP(t, nw)

	caPEM, err := os.ReadFile(fixture.certs.caFile)
	if err != nil {
		t.Fatalf("reading the CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("the generated CA contains no parseable certificate")
	}
	// The server certificate carries a localhost SAN. Verifying by name
	// instead of by the host-mapped address keeps the test independent of
	// how Docker exposes ports on the host.
	tlsConfig := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS12}

	t.Run("seeded entries", func(t *testing.T) {
		conn, err := ldap.DialURL("ldap://" + containerAddr(t, fixture.container, "389/tcp"))
		if err != nil {
			t.Fatalf("dialing LDAP: %v", err)
		}
		defer conn.Close()
		if err := conn.Bind(serviceBindDN, serviceBindPassword); err != nil {
			t.Fatalf("binding as the service account: %v", err)
		}

		alice := searchOne(t, conn, "(uid=alice)")
		if got := alice.GetAttributeValue("cn"); got != "Alice Example" {
			t.Errorf("alice cn = %q, want Alice Example", got)
		}
		memberOf := alice.GetAttributeValues("memberOf")
		if len(memberOf) != 1 || memberOf[0] != "cn=vpn-users,ou=groups,dc=example,dc=com" {
			t.Errorf("alice memberOf = %v, want the vpn-users group", memberOf)
		}

		crlf := searchOne(t, conn, "(uid=crlf)")
		if got := crlf.GetAttributeValue("cn"); !strings.Contains(got, "\r\n") {
			t.Errorf("crlf cn = %q, want a value containing CRLF", got)
		}
	})

	t.Run("ldaps", func(t *testing.T) {
		conn, err := ldap.DialURL("ldaps://"+containerAddr(t, fixture.container, "636/tcp"), ldap.DialWithTLSConfig(tlsConfig))
		if err != nil {
			t.Fatalf("dialing LDAPS: %v", err)
		}
		defer conn.Close()
		if err := conn.Bind(serviceBindDN, serviceBindPassword); err != nil {
			t.Fatalf("binding over LDAPS: %v", err)
		}
	})

	t.Run("starttls", func(t *testing.T) {
		conn, err := ldap.DialURL("ldap://" + containerAddr(t, fixture.container, "389/tcp"))
		if err != nil {
			t.Fatalf("dialing LDAP: %v", err)
		}
		defer conn.Close()
		if err := conn.StartTLS(tlsConfig); err != nil {
			t.Fatalf("starting StartTLS: %v", err)
		}
		if err := conn.Bind(serviceBindDN, serviceBindPassword); err != nil {
			t.Fatalf("binding over StartTLS: %v", err)
		}
	})
}

func searchOne(t *testing.T, conn *ldap.Conn, filter string) *ldap.Entry {
	t.Helper()
	result, err := conn.Search(ldap.NewSearchRequest(
		ldapBaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2,
		0,
		false,
		filter,
		[]string{"uid", "cn", "memberOf"},
		nil,
	))
	if err != nil {
		t.Fatalf("searching %s: %v", filter, err)
	}
	if len(result.Entries) != 1 {
		t.Fatalf("search %s returned %d entries, want 1", filter, len(result.Entries))
	}
	return result.Entries[0]
}
