// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func lookupFrom(values map[string]string) lookupFunc {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func minimalEnv(overrides map[string]string) map[string]string {
	values := map[string]string{
		"LDAP_URL":           "ldaps://ldap.example.com:636",
		"LDAP_BASE_DN":       "dc=example,dc=com",
		"LDAP_BIND_DN":       "cn=svc,dc=example,dc=com",
		"LDAP_BIND_PASSWORD": "secret",
	}
	for k, v := range overrides {
		values[k] = v
	}
	return values
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := load(lookupFrom(minimalEnv(nil)))
	if err != nil {
		t.Fatalf("load() error = %v", err)
	}

	if cfg.ListenAddr != ":8080" || cfg.MetricsAddr != ":9090" {
		t.Errorf("unexpected listener defaults: %q, %q", cfg.ListenAddr, cfg.MetricsAddr)
	}
	if cfg.AuthRealm != "Restricted" || cfg.LogLevel != "info" || cfg.LogFormat != "json" {
		t.Errorf("unexpected HTTP/logging defaults: %+v", cfg)
	}
	if cfg.LDAP.UserFilter != "({username_attribute}={username})" {
		t.Errorf("unexpected user filter default: %q", cfg.LDAP.UserFilter)
	}
	if cfg.LDAP.UsernameAttribute != "uid" || cfg.LDAP.FullNameAttribute != "cn" {
		t.Errorf("unexpected attribute defaults: %q, %q", cfg.LDAP.UsernameAttribute, cfg.LDAP.FullNameAttribute)
	}
	if cfg.LDAP.DialTimeout != 5*time.Second || cfg.LDAP.RequestTimeout != 10*time.Second {
		t.Errorf("unexpected timeout defaults: %v, %v", cfg.LDAP.DialTimeout, cfg.LDAP.RequestTimeout)
	}
	if cfg.LDAP.PoolSize != 5 || cfg.LDAP.PoolIdleTimeout != 60*time.Second {
		t.Errorf("unexpected pool defaults: %d, %v", cfg.LDAP.PoolSize, cfg.LDAP.PoolIdleTimeout)
	}
}

func TestLoadRequiresURLAndBaseDN(t *testing.T) {
	_, err := load(lookupFrom(map[string]string{}))
	if err == nil {
		t.Fatal("load() error = nil, want error")
	}
	for _, want := range []string{"LDAP_URL is required", "LDAP_BASE_DN is required"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

func TestLoadRejectsStartTLSWithLDAPS(t *testing.T) {
	_, err := load(lookupFrom(minimalEnv(map[string]string{"LDAP_STARTTLS": "true"})))
	if err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("load() error = %v, want StartTLS/LDAPS conflict", err)
	}
}

func TestLoadPlaintextPolicy(t *testing.T) {
	env := minimalEnv(map[string]string{"LDAP_URL": "ldap://ldap.example.com:389"})
	if _, err := load(lookupFrom(env)); err == nil || !strings.Contains(err.Error(), "plaintext LDAP is disabled") {
		t.Fatalf("load() error = %v, want plaintext rejection", err)
	}

	env["LDAP_ALLOW_PLAINTEXT"] = "true"
	if _, err := load(lookupFrom(env)); err != nil {
		t.Fatalf("load() with LDAP_ALLOW_PLAINTEXT error = %v", err)
	}
}

func TestLoadRejectsHalfBindCredentials(t *testing.T) {
	for _, overrides := range []map[string]string{
		{"LDAP_BIND_PASSWORD": ""},
		{"LDAP_BIND_DN": ""},
	} {
		_, err := load(lookupFrom(minimalEnv(overrides)))
		if err == nil || !strings.Contains(err.Error(), "must be set together") {
			t.Fatalf("load(%v) error = %v, want bind pair error", overrides, err)
		}
	}
}

func TestLoadRejectsFilterWithoutUsername(t *testing.T) {
	_, err := load(lookupFrom(minimalEnv(map[string]string{"LDAP_USER_FILTER": "(uid=static)"})))
	if err == nil || !strings.Contains(err.Error(), "must contain {username}") {
		t.Fatalf("load() error = %v, want {username} requirement", err)
	}
}

func TestLoadRejectsInvalidFilter(t *testing.T) {
	_, err := load(lookupFrom(minimalEnv(map[string]string{"LDAP_USER_FILTER": "((uid={username})"})))
	if err == nil || !strings.Contains(err.Error(), "not a valid LDAP filter") {
		t.Fatalf("load() error = %v, want invalid filter", err)
	}
}

func TestLoadRejectsUnknownPlaceholder(t *testing.T) {
	_, err := load(lookupFrom(minimalEnv(map[string]string{"LDAP_USER_FILTER": "(uid={username}{nope})"})))
	if err == nil || !strings.Contains(err.Error(), "unknown placeholder") {
		t.Fatalf("load() error = %v, want unknown placeholder", err)
	}
}

func TestLoadRejectsCredentialsInURL(t *testing.T) {
	_, err := load(lookupFrom(minimalEnv(map[string]string{"LDAP_URL": "ldaps://user:pass@ldap.example.com:636"}))) //nolint:gosec // test fixture for embedded credentials.
	if err == nil || !strings.Contains(err.Error(), "credentials must not be embedded") {
		t.Fatalf("load() error = %v, want embedded-credential rejection", err)
	}
}

func TestLoadRejectsInvalidTrustedProxy(t *testing.T) {
	_, err := load(lookupFrom(minimalEnv(map[string]string{"TRUSTED_PROXIES": "10.0.0.0/8,nope"})))
	if err == nil || !strings.Contains(err.Error(), "TRUSTED_PROXIES") {
		t.Fatalf("load() error = %v, want CIDR error", err)
	}
}

func TestLoadReadsPasswordFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "password")
	if err := os.WriteFile(path, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := load(lookupFrom(minimalEnv(map[string]string{
		"LDAP_BIND_PASSWORD":      "",
		"LDAP_BIND_PASSWORD_FILE": path,
	})))
	if err != nil {
		t.Fatalf("load() error = %v", err)
	}
	if cfg.LDAP.BindPassword != "from-file" {
		t.Errorf("BindPassword = %q, want %q", cfg.LDAP.BindPassword, "from-file")
	}
}

func TestLoadRejectsPasswordAndFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "password")
	if err := os.WriteFile(path, []byte("from-file"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := load(lookupFrom(minimalEnv(map[string]string{"LDAP_BIND_PASSWORD_FILE": path})))
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("load() error = %v, want mutual exclusion error", err)
	}
}

func TestRenderUserFilterEscapesUsername(t *testing.T) {
	l := LDAPConfig{
		UserFilter:        "({username_attribute}={username})",
		UsernameAttribute: "uid",
	}

	got := l.RenderUserFilter("*)(uid=*")
	want := `(uid=\2a\29\28uid=\2a)`
	if got != want {
		t.Errorf("RenderUserFilter() = %q, want %q", got, want)
	}
}

func TestRenderAuthorizationFilter(t *testing.T) {
	l := LDAPConfig{UsernameAttribute: "uid", FullNameAttribute: "cn"}
	if got := l.RenderAuthorizationFilter("user"); got != "" {
		t.Errorf("RenderAuthorizationFilter() without filter = %q, want empty", got)
	}

	l.AuthorizationFilter = "(memberOf=cn=admins,dc=example,dc=com)"
	got := l.RenderAuthorizationFilter("user")
	if want := "(memberOf=cn=admins,dc=example,dc=com)"; got != want {
		t.Errorf("RenderAuthorizationFilter() = %q, want %q", got, want)
	}
}

func TestLoadRejectsNonLowercasePlaceholder(t *testing.T) {
	for _, filter := range []string{"(uid={username}{User})", "(uid={username}{user2})"} {
		_, err := load(lookupFrom(minimalEnv(map[string]string{"LDAP_USER_FILTER": filter})))
		if err == nil || !strings.Contains(err.Error(), "unknown placeholder") {
			t.Fatalf("load(%q) error = %v, want unknown placeholder", filter, err)
		}
	}
}

func TestLoadAllowsEscapedLiteralBraces(t *testing.T) {
	_, err := load(lookupFrom(minimalEnv(map[string]string{
		"LDAP_USER_FILTER": `(&(uid={username})(cn=\7bliteral\7d))`,
	})))
	if err != nil {
		t.Fatalf("load() error = %v, want escaped braces to be accepted", err)
	}
}

func TestRenderUserDNTemplate(t *testing.T) {
	l := LDAPConfig{}
	if got := l.RenderUserDNTemplate("alice"); got != "" {
		t.Errorf("RenderUserDNTemplate() without template = %q, want empty", got)
	}

	l.UserDNTemplate = "name={username},app=ldap-auth,dc=example,dc=com"
	if got, want := l.RenderUserDNTemplate("alice"), "name=alice,app=ldap-auth,dc=example,dc=com"; got != want {
		t.Errorf("RenderUserDNTemplate() = %q, want %q", got, want)
	}

	if got := l.RenderUserDNTemplate("ali,ce"); !strings.Contains(got, `ali\,ce`) {
		t.Errorf("RenderUserDNTemplate() = %q, want the comma escaped", got)
	}
}

func TestLoadRejectsBadDNTemplate(t *testing.T) {
	for _, template := range []string{
		"user=alice,dc=example,dc=com",
		"user={User},dc=example,dc=com",
		"={username},dc=example,dc=com",
	} {
		_, err := load(lookupFrom(minimalEnv(map[string]string{"LDAP_USER_DN_TEMPLATE": template})))
		if err == nil {
			t.Fatalf("load(%q) error = nil, want error", template)
		}
	}

	if _, err := load(lookupFrom(minimalEnv(map[string]string{"LDAP_TOKEN_BIND_DN": "not a dn"}))); err == nil {
		t.Fatal("load() with an invalid LDAP_TOKEN_BIND_DN error = nil, want error")
	}
}
