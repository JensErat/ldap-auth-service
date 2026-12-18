//go:build integration && integration_kanidm

// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	tcwait "github.com/testcontainers/testcontainers-go/wait"
)

// The Kanidm tier proves the production pairing: LDAPS only, a service-account
// API token for search binds, name/displayname attributes, class=account
// filtering and memberof authorization.

const (
	kanidmDomain = "idm.example.com"
	kanidmBaseDN = "dc=idm,dc=example,dc=com"

	kanidmUserPassword = "Xk7-alice-2026-Vpn-Pw"
	kanidmBobPassword  = "Xk7-bob-2026-Vpn-Pw"

	kanidmGroupDN = "spn=vpn-users@idm.example.com," + kanidmBaseDN
)

type kanidmFixture struct {
	caFile       string
	server       testcontainers.Container
	tools        testcontainers.Container
	token        string
	machineToken string
	adminPW      string
}

func kanidmEnv() map[string]string {
	return map[string]string{
		"KANIDM_DOMAIN":          kanidmDomain,
		"KANIDM_ORIGIN":          "https://" + kanidmDomain + ":8443",
		"KANIDM_TLS_CHAIN":       "/data/chain.pem",
		"KANIDM_TLS_KEY":         "/data/key.pem",
		"KANIDM_BINDADDRESS":     "0.0.0.0:8443",
		"KANIDM_LDAPBINDADDRESS": "0.0.0.0:3636",
		"KANIDM_DB_PATH":         "/data/kanidm.db",
	}
}

func startKanidm(t *testing.T, nw *testcontainers.DockerNetwork) *kanidmFixture {
	t.Helper()

	dataDir := t.TempDir()
	mounts := testcontainers.Mounts(testcontainers.BindMount(dataDir, "/data"))
	env := kanidmEnv()
	serverImage := image(t, "KANIDM_SERVER_IMAGE")

	// Generate a CA and TLS material into the shared data directory.
	startContainer(t, testcontainers.ContainerRequest{
		Image:      serverImage,
		Cmd:        []string{"/sbin/kanidmd", "cert-generate"},
		Env:        env,
		Mounts:     mounts,
		WaitingFor: tcwait.ForExit().WithExitTimeout(2 * time.Minute),
	})

	server := startContainer(t, testcontainers.ContainerRequest{
		Image:          serverImage,
		Env:            env,
		Mounts:         mounts,
		ExposedPorts:   []string{"8443/tcp", "3636/tcp"},
		Networks:       []string{nw.Name},
		NetworkAliases: networkAliases(nw, kanidmDomain),
		WaitingFor: tcwait.ForAll(
			tcwait.ForListeningPort("3636/tcp"),
			tcwait.ForLog("Ready to rock"),
		).WithDeadline(2 * time.Minute),
	})

	tools := startContainer(t, testcontainers.ContainerRequest{
		Image:      image(t, "KANIDM_TOOLS_IMAGE"),
		Cmd:        []string{"sleep", "infinity"},
		Mounts:     mounts,
		Networks:   []string{nw.Name},
		WaitingFor: tcwait.ForExec([]string{"sleep", "0"}),
	})

	fixture := &kanidmFixture{
		caFile: filepath.Join(dataDir, "ca.pem"),
		server: server,
		tools:  tools,
	}
	fixture.adminPW = recoverKanidmPassword(t, server, "idm_admin")
	fixture.provision(t)
	return fixture
}

func recoverKanidmPassword(t *testing.T, server testcontainers.Container, account string) string {
	t.Helper()

	code, reader, err := server.Exec(t.Context(), []string{"/sbin/kanidmd", "recover-account", account})
	if err != nil {
		t.Fatalf("recovering %s: %v", account, err)
	}
	out, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("reading recover-account output: %v", err)
	}
	if code != 0 {
		t.Fatalf("recover-account %s exited %d:\n%s", account, code, redact(string(out)))
	}
	match := regexp.MustCompile(`new_password: "([^"]+)"`).FindStringSubmatch(string(out))
	if match == nil {
		t.Fatalf("no password in recover-account output:\n%s", redact(string(out)))
	}
	return match[1]
}

// provision creates a user in the vpn group, a user outside it, and a
// read-only service-account API token using the kanidm CLI.
func (f *kanidmFixture) provision(t *testing.T) {
	t.Helper()

	toolsID := f.tools.GetContainerID()

	run := func(inputs func(prompt string) string, args ...string) string {
		t.Helper()
		return runKanidmCLI(t, toolsID, inputs, args...)
	}
	admin := func(string) string { return f.adminPW }
	userPassword := func(prompt string) string {
		if strings.Contains(prompt, "new posix") || strings.Contains(prompt, "reenter") {
			return kanidmUserPassword
		}
		return f.adminPW
	}
	bobPassword := func(prompt string) string {
		if strings.Contains(prompt, "new posix") || strings.Contains(prompt, "reenter") {
			return kanidmBobPassword
		}
		return f.adminPW
	}

	run(admin, "login", "-D", "idm_admin")
	run(admin, "group", "create", "vpn-users")

	for _, person := range []struct {
		name     string
		display  string
		password func(string) string
	}{
		{"alice", "Alice Liddell", userPassword},
		{"bob", "Bob Builder", bobPassword},
	} {
		run(admin, "person", "create", person.name, person.display)
		run(admin, "person", "posix", "set", person.name, "--shell", "/bin/sh")
		run(person.password, "person", "posix", "set-password", person.name)
	}
	run(admin, "group", "add-members", "vpn-users", "alice")

	run(admin, "service-account", "create", "ldap_auth", "LDAPauth", "idm_admins")
	// Grant the service account read access to people; without it a token
	// bind only sees its own entry.
	run(admin, "group", "add-members", "idm_people_pii_read", "ldap_auth")
	output := run(admin, "service-account", "api-token", "generate", "ldap_auth", "integration")
	f.token = regexp.MustCompile(`eyJ[A-Za-z0-9_.\-]+`).FindString(output)
	if f.token == "" {
		t.Fatalf("no API token in CLI output:\n%s", redact(output))
	}

	// A service account that authenticates through the forward-auth endpoint.
	run(admin, "service-account", "create", "machine-auth", "MachineAuth", "idm_admins")
	machineOutput := run(admin, "service-account", "api-token", "generate", "machine-auth", "nightly")
	f.machineToken = regexp.MustCompile(`eyJ[A-Za-z0-9_.\-]+`).FindString(machineOutput)
	if f.machineToken == "" {
		t.Fatalf("no machine API token in CLI output:\n%s", redact(machineOutput))
	}
	// The search account must be able to read service accounts.
	run(admin, "group", "add-members", "idm_service_account_admins", "ldap_auth")
}

// syncBuffer is a bytes.Buffer safe for concurrent writers and readers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *syncBuffer) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Len()
}

var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

var (
	recoveredPasswordPattern = regexp.MustCompile(`new_password: "[^"]*"`)
	tokenPattern             = regexp.MustCompile(`eyJ[A-Za-z0-9_.\-]+`)
)

// redact removes generated credentials from output before it is logged.
func redact(s string) string {
	s = recoveredPasswordPattern.ReplaceAllString(s, `new_password: "[REDACTED]"`)
	s = tokenPattern.ReplaceAllString(s, "[REDACTED]")
	for _, password := range []string{kanidmUserPassword, kanidmBobPassword} {
		s = strings.ReplaceAll(s, password, "[REDACTED]")
	}
	return s
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// runKanidmCLI drives the interactive kanidm CLI inside the tools container.
// The CLI refuses to read passwords from a non-terminal, so the docker exec is
// wrapped in script(1); an input is written whenever a password prompt appears.
func runKanidmCLI(t *testing.T, toolsID string, inputFor func(prompt string) string, args ...string) string {
	t.Helper()

	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = shellQuote(arg)
	}
	command := fmt.Sprintf(
		"docker exec -it %s kanidm -H https://%s:8443 -C /data/ca.pem %s",
		toolsID, kanidmDomain, strings.Join(quoted, " "),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, "script", "-qec", command, "/dev/null") //nolint:gosec // test-controlled command
	output := &syncBuffer{}
	cmd.Stdout = output
	cmd.Stderr = output
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("creating stdin pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting %q: %v", command, err)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	consumed := 0
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("kanidm %s failed: %v\n%s", strings.Join(args, " "), err, redact(output.String()))
			}
			return output.String()
		case <-ctx.Done():
			t.Fatalf("kanidm %s timed out\n%s", strings.Join(args, " "), redact(output.String()))
		case <-ticker.C:
			snapshot := output.String()
			window := ansiPattern.ReplaceAllString(snapshot[consumed:], "")
			trimmed := strings.TrimSpace(window)
			if !strings.HasSuffix(trimmed, ":") || !strings.Contains(strings.ToLower(trimmed), "password") {
				continue
			}
			if _, err := io.WriteString(stdin, inputFor(strings.ToLower(trimmed))+"\n"); err != nil {
				t.Fatalf("writing to the kanidm CLI: %v", err)
			}
			consumed = len(snapshot)
		}
	}
}

func kanidmAuthEnv(token, authorizationFilter string) map[string]string {
	return map[string]string{
		"LDAP_URL":                  "ldaps://" + kanidmDomain + ":3636",
		"LDAP_STARTTLS":             "false",
		"LDAP_BIND_DN":              "dn=token",
		"LDAP_BIND_PASSWORD":        token,
		"LDAP_BASE_DN":              kanidmBaseDN,
		"LDAP_USERNAME_ATTRIBUTE":   "name",
		"LDAP_FULLNAME_ATTRIBUTE":   "displayname",
		"LDAP_USER_FILTER":          "(&(class=account)(name={username}))",
		"LDAP_AUTHORIZATION_FILTER": authorizationFilter,
	}
}

func kanidmServiceAccountEnv(searchToken string) map[string]string {
	env := kanidmAuthEnv(searchToken, "")
	env["LDAP_TOKEN_BIND_DN"] = "dn=token"
	env["LDAP_USER_FILTER"] = "(&(|(class=account)(class=service_account))(name={username}))"
	return env
}

func TestKanidm(t *testing.T) {
	nw := newNetwork(t)
	fixture := startKanidm(t, nw)
	certs := &testCerts{caFile: fixture.caFile}

	auth := startAuth(t, authOptions{network: nw, certs: certs, env: kanidmAuthEnv(fixture.token, "")})
	public := containerURL(t, auth, "8080/tcp")
	requireEventuallyStatus(t, public+"/readyz", http.StatusOK, 20*time.Second)

	t.Run("valid credentials", func(t *testing.T) {
		resp := getWithBasicAuth(t, public+"/auth", "alice", kanidmUserPassword)
		requireStatus(t, resp, http.StatusOK)
		if got := resp.Header.Get("X-Auth-User"); got != "alice" {
			t.Errorf("X-Auth-User = %q, want alice", got)
		}
		if got := resp.Header.Get("X-Auth-Name"); got != "Alice Liddell" {
			t.Errorf("X-Auth-Name = %q, want Alice Liddell", got)
		}
	})

	t.Run("group authorization", func(t *testing.T) {
		authz := startAuth(t, authOptions{
			network: nw,
			certs:   certs,
			env:     kanidmAuthEnv(fixture.token, "(memberof="+kanidmGroupDN+")"),
		})
		authzPublic := containerURL(t, authz, "8080/tcp")

		resp := getWithBasicAuth(t, authzPublic+"/auth", "alice", kanidmUserPassword)
		if resp.StatusCode != http.StatusOK {
			t.Logf("service logs:\n%s", redact(tail(containerLogs(t, authz), 3000)))
			t.Logf("kanidm logs:\n%s", redact(tail(containerLogs(t, fixture.server), 3000)))
		}
		requireStatus(t, resp, http.StatusOK)
		requireStatus(t, getWithBasicAuth(t, authzPublic+"/auth", "bob", kanidmBobPassword), http.StatusForbidden)
	})

	t.Run("wrong password", func(t *testing.T) {
		resp := getWithBasicAuth(t, public+"/auth", "alice", "wrong-password")
		requireStatus(t, resp, http.StatusUnauthorized)
	})

	t.Run("service account token", func(t *testing.T) {
		authSA := startAuth(t, authOptions{
			network: nw,
			certs:   certs,
			env:     kanidmServiceAccountEnv(fixture.token),
		})
		publicSA := containerURL(t, authSA, "8080/tcp")
		requireEventuallyStatus(t, publicSA+"/readyz", http.StatusOK, 20*time.Second)

		resp := getWithBasicAuth(t, publicSA+"/auth", "machine-auth", fixture.machineToken)
		if resp.StatusCode != http.StatusOK {
			t.Logf("service logs:\n%s", redact(tail(containerLogs(t, authSA), 4000)))
			t.Logf("kanidm logs:\n%s", redact(tail(containerLogs(t, fixture.server), 4000)))
		}
		requireStatus(t, resp, http.StatusOK)
		if got := resp.Header.Get("X-Auth-User"); got != "machine-auth" {
			t.Errorf("X-Auth-User = %q, want machine-auth", got)
		}

		// A token cannot claim a different account.
		mismatch := getWithBasicAuth(t, publicSA+"/auth", "alice", fixture.machineToken)
		if mismatch.StatusCode != http.StatusUnauthorized {
			t.Logf("service logs:\n%s", redact(tail(containerLogs(t, authSA), 4000)))
			t.Logf("kanidm logs:\n%s", redact(tail(containerLogs(t, fixture.server), 4000)))
		}
		requireStatus(t, mismatch, http.StatusUnauthorized)
		// A wrong token is rejected (last: failed binds can softlock).
		wrong := getWithBasicAuth(t, publicSA+"/auth", "machine-auth", "wrong-token")
		if wrong.StatusCode != http.StatusUnauthorized {
			t.Logf("service logs:\n%s", redact(tail(containerLogs(t, authSA), 4000)))
			t.Logf("kanidm logs:\n%s", redact(tail(containerLogs(t, fixture.server), 4000)))
		}
		requireStatus(t, wrong, http.StatusUnauthorized)
	})

	t.Run("directory down is 503", func(t *testing.T) {
		stopContainer(t, fixture.server)
		requireEventuallyStatus(t, public+"/readyz", http.StatusServiceUnavailable, 20*time.Second)
		resp := getWithBasicAuth(t, public+"/auth", "alice", kanidmUserPassword)
		requireStatus(t, resp, http.StatusServiceUnavailable)
	})
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
