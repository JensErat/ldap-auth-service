//go:build integration && integration_kanidm

// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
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
	caFile        string
	server        testcontainers.Container
	tools         testcontainers.Container
	personTools   testcontainers.Container
	token         string
	machineToken  string
	machineToken2 string
	adminPW       string
	appUUID       string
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

	tools := startKanidmTools(t, nw, mounts)
	personTools := startKanidmTools(t, nw, mounts)

	fixture := &kanidmFixture{
		caFile:      filepath.Join(dataDir, "ca.pem"),
		server:      server,
		tools:       tools,
		personTools: personTools,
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

	// Application used for person application passwords.
	run(admin, "system", "application", "create", "ldap-auth", "LDAPauth", "vpn-users")
	applicationOut := run(admin, "system", "application", "get", "ldap-auth")
	// The application's own uuid is the top-level "id"; other uuids in the
	// dump belong to nested entries such as the linked group.
	applicationJSON := ansiPattern.ReplaceAllString(applicationOut, "")
	start := strings.Index(applicationJSON, "{")
	var application struct {
		ID string `json:"id"`
	}
	var decodeErr error
	if start < 0 {
		decodeErr = errors.New("no JSON object in output")
	} else {
		// Decode stops at the end of the first JSON value, so trailing prompt
		// text is ignored. The output is dumped on failure because this is
		// coupled to Kanidm's CLI format.
		decodeErr = json.NewDecoder(strings.NewReader(applicationJSON[start:])).Decode(&application)
	}
	if decodeErr != nil || application.ID == "" {
		t.Fatalf("no application id in CLI output (%v):\n%s", decodeErr, redact(applicationOut))
	}
	f.appUUID = application.ID

	// A service account that authenticates through the forward-auth endpoint.
	run(admin, "service-account", "create", "machine-auth", "MachineAuth", "idm_admins")
	machineOutput := run(admin, "service-account", "api-token", "generate", "machine-auth", "nightly")
	f.machineToken = regexp.MustCompile(`eyJ[A-Za-z0-9_.\-]+`).FindString(machineOutput)
	if f.machineToken == "" {
		t.Fatalf("no machine API token in CLI output:\n%s", redact(machineOutput))
	}
	// A second service account, to prove one token cannot claim another.
	run(admin, "service-account", "create", "machine-auth2", "MachineAuth2", "idm_admins")
	machine2Output := run(admin, "service-account", "api-token", "generate", "machine-auth2", "nightly")
	f.machineToken2 = regexp.MustCompile(`eyJ[A-Za-z0-9_.\-]+`).FindString(machine2Output)
	if f.machineToken2 == "" {
		t.Fatalf("no second machine API token in CLI output:\n%s", redact(machine2Output))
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
	// Reset tokens and minted application passwords share this shape.
	groupedSecretPattern = regexp.MustCompile(`[a-z0-9]{5}-[a-z0-9]{5}-[a-z0-9]{5}-[a-z0-9]{5}`)
	appPasswordPattern   = regexp.MustCompile(`secret: \S+`)
	totpSecretPattern    = regexp.MustCompile(`Secret: [A-Z2-7]+`)
)

// redact removes generated credentials from output before it is logged.
func redact(s string) string {
	s = recoveredPasswordPattern.ReplaceAllString(s, `new_password: "[REDACTED]"`)
	s = tokenPattern.ReplaceAllString(s, "[REDACTED]")
	s = groupedSecretPattern.ReplaceAllString(s, "[REDACTED]")
	s = appPasswordPattern.ReplaceAllString(s, "secret: [REDACTED]")
	s = totpSecretPattern.ReplaceAllString(s, "Secret: [REDACTED]")
	for _, password := range []string{kanidmUserPassword, kanidmBobPassword, kanidmAliceAccountPassword} {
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

	pending := ""
	return runInteractive(t, toolsID, func(chunk string) string {
		pending += ansiPattern.ReplaceAllString(chunk, "")
		trimmed := strings.TrimSpace(pending)
		if !(strings.HasSuffix(trimmed, ":") || strings.HasSuffix(trimmed, "]")) || !promptish(trimmed) {
			return ""
		}
		pending = ""
		return inputFor(strings.ToLower(trimmed)) + "\n"
	}, args...)
}

// runInteractive runs a docker exec through script(1) and calls onOutput with
// each new output chunk. A non-empty return value is written to the terminal.
func runInteractive(t *testing.T, toolsID string, onOutput func(chunk string) string, args ...string) string {
	t.Helper()

	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = shellQuote(arg)
	}
	command := fmt.Sprintf(
		"docker exec -it %s kanidm -H https://%s:8443 -C /data/ca.pem %s",
		toolsID, kanidmDomain, strings.Join(quoted, " "),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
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
			full := output.String()
			if len(full) == consumed {
				continue
			}
			chunk := full[consumed:]
			consumed = len(full)
			if input := onOutput(chunk); input != "" {
				if _, err := io.WriteString(stdin, input); err != nil {
					t.Fatalf("writing to the kanidm CLI: %v", err)
				}
			}
		}
	}
}

// promptish reports whether text looks like an interactive credential prompt.
func promptish(text string) bool {
	lower := strings.ToLower(text)
	for _, word := range []string{"password", "totp", "code", "label", "confirm", "[y/n]"} {
		if strings.Contains(lower, word) {
			return true
		}
	}
	return false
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
		// Another service account's token cannot claim machine-auth; this
		// exercises the WhoAmI mismatch against a real directory.
		requireStatus(t, getWithBasicAuth(t, publicSA+"/auth", "machine-auth", fixture.machineToken2), http.StatusUnauthorized)

		// A wrong token is rejected (last: failed binds can softlock).
		wrong := getWithBasicAuth(t, publicSA+"/auth", "machine-auth", "wrong-token")
		if wrong.StatusCode != http.StatusUnauthorized {
			t.Logf("service logs:\n%s", redact(tail(containerLogs(t, authSA), 4000)))
			t.Logf("kanidm logs:\n%s", redact(tail(containerLogs(t, fixture.server), 4000)))
		}
		requireStatus(t, wrong, http.StatusUnauthorized)
	})

	t.Run("application password", func(t *testing.T) {
		resetOut := runKanidmCLI(t, fixture.tools.GetContainerID(), func(string) string { return fixture.adminPW }, "person", "credential", "create-reset-token", "alice")
		resetToken := regexp.MustCompile(`[a-z0-9]{5}-[a-z0-9]{5}-[a-z0-9]{5}-[a-z0-9]{5}`).FindString(resetOut)
		if resetToken == "" {
			t.Fatalf("no reset token in output:\n%s", redact(resetOut))
		}

		personToolsID := fixture.personTools.GetContainerID()
		secret := setKanidmPasswordAndTOTP(t, personToolsID, resetToken, kanidmAliceAccountPassword)
		runKanidmCLI(t, personToolsID, totpOrPassword(secret, kanidmAliceAccountPassword), "login", "-D", "alice")

		mintOutput := runKanidmCLI(t, personToolsID, totpOrPassword(secret, kanidmAliceAccountPassword),
			"person", "applications", "create", "alice", fixture.appUUID, "laptop")
		match := regexp.MustCompile(`secret: (\S+)`).FindStringSubmatch(mintOutput)
		if match == nil {
			t.Fatalf("no application password in output:\n%s", redact(mintOutput))
		}
		appPassword := match[1]

		authApp := startAuth(t, authOptions{network: nw, certs: certs, env: kanidmApplicationPasswordEnv(fixture.token)})
		publicApp := containerURL(t, authApp, "8080/tcp")
		requireEventuallyStatus(t, publicApp+"/readyz", http.StatusOK, 20*time.Second)

		resp := getWithBasicAuth(t, publicApp+"/auth", "alice", appPassword)
		if resp.StatusCode != http.StatusOK {
			t.Logf("service logs:\n%s", redact(tail(containerLogs(t, authApp), 4000)))
			t.Logf("kanidm logs:\n%s", redact(tail(containerLogs(t, fixture.server), 4000)))
		}
		requireStatus(t, resp, http.StatusOK)
		if got := resp.Header.Get("X-Auth-User"); got != "alice" {
			t.Errorf("X-Auth-User = %q, want alice", got)
		}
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

const kanidmAliceAccountPassword = "Vq7#mKp2$Lw9@Rt4"

func startKanidmTools(t *testing.T, nw *testcontainers.DockerNetwork, mounts testcontainers.ContainerMounts) testcontainers.Container {
	t.Helper()
	return startContainer(t, testcontainers.ContainerRequest{
		Image:      image(t, "KANIDM_TOOLS_IMAGE"),
		Cmd:        []string{"sleep", "infinity"},
		Mounts:     mounts,
		Networks:   []string{nw.Name},
		WaitingFor: tcwait.ForExec([]string{"sleep", "0"}),
	})
}

func kanidmApplicationPasswordEnv(searchToken string) map[string]string {
	env := kanidmAuthEnv(searchToken, "")
	env["LDAP_USER_DN_TEMPLATE"] = "name={username},app=ldap-auth," + kanidmBaseDN
	return env
}

// totp computes the code Kanidm expects (SHA256, 6 digits, 30 second step).
func totp(secret string, now time.Time) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(now.Unix()/30))
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff) % 1_000_000
	return fmt.Sprintf("%06d", code), nil
}

func totpOrPassword(secret, password string) func(string) string {
	return func(prompt string) string {
		lower := strings.ToLower(prompt)
		switch {
		case strings.Contains(lower, "[y/n]"):
			return "y"
		case strings.Contains(lower, "totp") || strings.Contains(lower, "code"):
			code, err := totp(secret, time.Now())
			if err != nil {
				return ""
			}
			return code
		default:
			return password
		}
	}
}

// setKanidmPasswordAndTOTP drives the reset-token credential REPL to set a
// password and register a TOTP, returning the TOTP secret.
func setKanidmPasswordAndTOTP(t *testing.T, toolsID, resetToken, password string) string {
	t.Helper()

	state := "command"
	attempts := 0
	var secret string
	full := ""

	output := runInteractive(t, toolsID, func(chunk string) string {
		full += ansiPattern.ReplaceAllString(chunk, "")
		trimmed := strings.TrimSpace(full)
		if match := regexp.MustCompile(`Secret: ([A-Z2-7]+)`).FindStringSubmatch(trimmed); match != nil {
			secret = match[1]
		}

		// Kanidm allows three TOTP attempts; recompute for each one.
		if strings.HasSuffix(trimmed, "TOTP:") && secret != "" && attempts < 3 {
			attempts++
			code, err := totp(secret, time.Now())
			if err != nil {
				t.Fatalf("computing TOTP: %v", err)
			}
			return code + "\n"
		}

		switch state {
		case "command":
			if strings.HasSuffix(trimmed, "# :") {
				state = "password"
				return "password\n"
			}
		case "password":
			if strings.HasSuffix(trimmed, "New password:") {
				return password + "\n"
			}
			if strings.HasSuffix(trimmed, "Confirm password:") {
				state = "totp-command"
				return password + "\n"
			}
		case "totp-command":
			if strings.HasSuffix(trimmed, "# :") {
				state = "totp-label"
				return "totp\n"
			}
		case "totp-label":
			if strings.HasSuffix(trimmed, "TOTP Label:") {
				state = "commit"
				return "integration\n"
			}
		case "commit":
			if strings.HasSuffix(trimmed, "# :") {
				return "commit\n"
			}
			if strings.HasSuffix(trimmed, "[y/n]") {
				state = "end"
				return "y\n"
			}
		case "end":
			if strings.HasSuffix(trimmed, "# :") {
				state = "done"
				return "end\n"
			}
		}
		return ""
	}, "person", "credential", "use-reset-token", resetToken)

	if secret == "" {
		t.Fatalf("no TOTP secret in the credential output:\n%s", redact(output))
	}
	return secret
}
