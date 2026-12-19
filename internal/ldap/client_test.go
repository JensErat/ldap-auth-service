// SPDX-License-Identifier: Apache-2.0

package ldap

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/vjeantet/goldap/message"
	"github.com/vjeantet/ldapserver"
	"go.uber.org/goleak"

	"github.com/JensErat/ldap-auth-service/internal/config"
	"github.com/JensErat/ldap-auth-service/internal/metrics"
)

const (
	baseDN    = "dc=example,dc=com"
	svcDN     = "cn=svc," + baseDN
	svcPass   = "svcpassword"
	aliceDN   = "uid=alice,ou=people," + baseDN
	alicePass = "alicepassword"
	bobDN     = "uid=bob,ou=people," + baseDN
	bobPass   = "bobpassword"
)

func TestMain(m *testing.M) {
	ldapserver.Logger = ldapserver.DiscardingLogger
	goleak.VerifyTestMain(m)
}

type bindAttempt struct {
	dn       string
	password string
}

type searchRecord struct {
	baseDN       string
	filter       string
	assertion    string
	connectionID int
}

type directoryState struct {
	mu            sync.Mutex
	bindAttempts  []bindAttempt
	searchRecords []searchRecord
	searchDelay   time.Duration
}

func (d *directoryState) binds() []bindAttempt {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]bindAttempt(nil), d.bindAttempts...)
}

func (d *directoryState) searches() []searchRecord {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]searchRecord(nil), d.searchRecords...)
}

func (d *directoryState) setSearchDelay(delay time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.searchDelay = delay
}

func (d *directoryState) delay() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.searchDelay
}

func (d *directoryState) handleBind(w ldapserver.ResponseWriter, r *ldapserver.Message) {
	msg := r.GetBindRequest()
	dn, password := string(msg.Name()), string(msg.AuthenticationSimple())
	resp := ldapserver.NewBindResponse(ldapserver.LDAPResultInvalidCredentials)

	d.mu.Lock()
	d.bindAttempts = append(d.bindAttempts, bindAttempt{dn: dn, password: password})
	d.mu.Unlock()

	switch {
	case dn == svcDN && password == svcPass:
		resp.SetResultCode(ldapserver.LDAPResultSuccess)
	case dn == aliceDN && password == alicePass:
		resp.SetResultCode(ldapserver.LDAPResultSuccess)
	case dn == bobDN && password == bobPass:
		resp.SetResultCode(ldapserver.LDAPResultSuccess)
	case dn == appDN && password == appPass:
		resp.SetResultCode(ldapserver.LDAPResultSuccess)
	case dn == "dn=token" && password == saToken:
		resp.SetResultCode(ldapserver.LDAPResultSuccess)
	}
	w.Write(resp)
}

func (d *directoryState) handleSearch(w ldapserver.ResponseWriter, r *ldapserver.Message) {
	msg := r.GetSearchRequest()
	baseDN, filter := string(msg.BaseObject()), msg.FilterString()

	d.mu.Lock()
	record := searchRecord{
		baseDN:       baseDN,
		filter:       filter,
		connectionID: r.Client.Numero,
	}
	if eq, ok := msg.Filter().(message.FilterEqualityMatch); ok {
		record.assertion = string(eq.AssertionValue())
	}
	d.searchRecords = append(d.searchRecords, record)
	d.mu.Unlock()

	if delay := d.delay(); delay > 0 {
		time.Sleep(delay)
	}

	done := func() {
		w.Write(ldapserver.NewSearchResultDoneResponse(ldapserver.LDAPResultSuccess))
	}

	switch {
	case filter == "(objectClass=*)":
		// Readiness probe against the base DN.
		done()
	case strings.HasPrefix(baseDN, "uid="):
		// Authorization search, base-scoped on the user's own entry.
		if strings.Contains(filter, "authorizedService=vpn") {
			entry := ldapserver.NewSearchResultEntry(baseDN)
			entry.AddAttribute("authorizedService", "vpn")
			w.Write(entry)
		}
		done()
	case strings.Contains(filter, "uid=alice"):
		entry := ldapserver.NewSearchResultEntry(aliceDN)
		entry.AddAttribute("uid", "alice")
		entry.AddAttribute("cn", "Alice Example")
		w.Write(entry)
		done()
	case strings.Contains(filter, "uid=bob"):
		entry := ldapserver.NewSearchResultEntry(bobDN)
		entry.AddAttribute("uid", "bob")
		entry.AddAttribute("cn", "Bob Example")
		w.Write(entry)
		done()
	case strings.Contains(filter, "uid=machine"):
		entry := ldapserver.NewSearchResultEntry(machineDN)
		entry.AddAttribute("uid", "machine")
		entry.AddAttribute("cn", "Machine Account")
		entry.AddAttribute("objectClass", "top", "service_account")
		w.Write(entry)
		done()
	case strings.Contains(filter, "uid=ambiguous"):
		entry := ldapserver.NewSearchResultEntry("uid=ambiguous1,ou=people," + baseDN)
		entry.AddAttribute("uid", "ambiguous1")
		w.Write(entry)
		entry = ldapserver.NewSearchResultEntry("uid=ambiguous2,ou=people," + baseDN)
		entry.AddAttribute("uid", "ambiguous2")
		w.Write(entry)
		done()
	case strings.Contains(filter, "uid=referral"):
		w.Write(ldapserver.NewSearchResultDoneResponse(ldapserver.LDAPResultReferral))
	default:
		done()
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	listener, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	return addr
}

func startDirectory(t *testing.T) (string, *directoryState) {
	t.Helper()
	addr := freeAddr(t)
	_, state := startDirectoryOn(t, addr)
	return addr, state
}

func startDirectoryOn(t *testing.T, addr string) (*ldapserver.Server, *directoryState) {
	t.Helper()

	state := &directoryState{}
	server := ldapserver.NewServer()
	routes := ldapserver.NewRouteMux()
	routes.Bind(state.handleBind)
	routes.Search(state.handleSearch)
	server.Handle(routes)

	// Bind synchronously so the listener exists before any goroutine reads or
	// writes server state; Serve only publishes it. Cleanup then closes the
	// listener, joins the serve goroutine and lets Stop reap open clients -
	// each step happens-after the previous one, which the race detector needs.
	var lc net.ListenConfig
	listener, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
		server.Stop()
	})

	return server, state
}

func newTestClient(t *testing.T, addr string, mutate func(*config.LDAPConfig)) *Client {
	t.Helper()

	cfg := config.LDAPConfig{
		URL:               "ldap://" + addr,
		AllowPlaintext:    true,
		BindDN:            svcDN,
		BindPassword:      svcPass,
		BaseDN:            baseDN,
		UserFilter:        "({username_attribute}={username})",
		UsernameAttribute: "uid",
		FullNameAttribute: "cn",
		DialTimeout:       time.Second,
		RequestTimeout:    2 * time.Second,
		PoolSize:          2,
		PoolIdleTimeout:   time.Minute,
	}
	if mutate != nil {
		mutate(&cfg)
	}

	m := metrics.New(prometheus.NewRegistry(), "test", "test", "go")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	client, err := NewClient(cfg, m, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func TestAuthenticateSuccess(t *testing.T) {
	addr, state := startDirectory(t)
	client := newTestClient(t, addr, nil)

	user, err := client.Authenticate(context.Background(), "alice", alicePass)
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if user.Username != "alice" || user.FullName != "Alice Example" || user.DN != aliceDN {
		t.Errorf("Authenticate() = %+v", user)
	}

	binds := state.binds()
	if len(binds) != 2 || binds[0].dn != svcDN || binds[1].dn != aliceDN {
		t.Errorf("bind attempts = %+v, want service bind then user bind", binds)
	}
}

func TestAuthenticateWrongPassword(t *testing.T) {
	addr, _ := startDirectory(t)
	client := newTestClient(t, addr, nil)

	if _, err := client.Authenticate(context.Background(), "alice", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Authenticate() error = %v, want ErrInvalidCredentials", err)
	}
}

func TestAuthenticateUnknownUser(t *testing.T) {
	addr, _ := startDirectory(t)
	client := newTestClient(t, addr, nil)

	if _, err := client.Authenticate(context.Background(), "nobody", "whatever"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Authenticate() error = %v, want ErrInvalidCredentials", err)
	}
}

func TestAuthenticateEmptyPasswordSendsNoBind(t *testing.T) {
	addr, state := startDirectory(t)
	client := newTestClient(t, addr, nil)

	if _, err := client.Authenticate(context.Background(), "alice", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Authenticate() error = %v, want ErrInvalidCredentials", err)
	}
	if binds := state.binds(); len(binds) != 0 {
		t.Errorf("bind attempts = %+v, want none", binds)
	}
}

func TestAuthenticateEscapesUsername(t *testing.T) {
	addr, state := startDirectory(t)
	client := newTestClient(t, addr, nil)

	if _, err := client.Authenticate(context.Background(), `*)(uid=*`, "whatever"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Authenticate() error = %v, want ErrInvalidCredentials", err)
	}

	searches := state.searches()
	if len(searches) == 0 {
		t.Fatal("no search reached the directory")
	}
	// The server-side filter string unescapes the value again, so assert on
	// the parsed assertion value: the escaping must leave the username as
	// one literal value, not a second filter.
	if want := "*)(uid=*"; searches[0].assertion != want {
		t.Errorf("search assertion value = %q, want %q", searches[0].assertion, want)
	}
}

func TestAuthenticateAmbiguousUser(t *testing.T) {
	addr, _ := startDirectory(t)
	client := newTestClient(t, addr, nil)

	if _, err := client.Authenticate(context.Background(), "ambiguous", "whatever"); !errors.Is(err, ErrAmbiguousUser) {
		t.Fatalf("Authenticate() error = %v, want ErrAmbiguousUser", err)
	}
}

func TestAuthenticateAuthorization(t *testing.T) {
	addr, _ := startDirectory(t)

	authorized := newTestClient(t, addr, func(cfg *config.LDAPConfig) {
		cfg.AuthorizationFilter = "(authorizedService=vpn)"
	})
	if _, err := authorized.Authenticate(context.Background(), "alice", alicePass); err != nil {
		t.Fatalf("Authenticate() with matching authorization error = %v", err)
	}

	denied := newTestClient(t, addr, func(cfg *config.LDAPConfig) {
		cfg.AuthorizationFilter = "(authorizedService=admin)"
	})
	if _, err := denied.Authenticate(context.Background(), "alice", alicePass); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("Authenticate() error = %v, want ErrNotAuthorized", err)
	}
}

func TestAuthenticateWrongPasswordSkipsAuthorization(t *testing.T) {
	addr, state := startDirectory(t)
	client := newTestClient(t, addr, func(cfg *config.LDAPConfig) {
		cfg.AuthorizationFilter = "(authorizedService=vpn)"
	})

	if _, err := client.Authenticate(context.Background(), "alice", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Authenticate() error = %v, want ErrInvalidCredentials", err)
	}
	for _, record := range state.searches() {
		if record.baseDN == aliceDN {
			t.Errorf("authorization search ran despite failed bind: %+v", record)
		}
	}
}

func TestAuthenticateReferralOnly(t *testing.T) {
	addr, state := startDirectory(t)
	client := newTestClient(t, addr, nil)

	if _, err := client.Authenticate(context.Background(), "referral", "whatever"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Authenticate() error = %v, want ErrInvalidCredentials", err)
	}

	// The connection was healthy, so it must be reused for the next request.
	if _, err := client.Authenticate(context.Background(), "alice", alicePass); err != nil {
		t.Fatalf("Authenticate() after referral error = %v", err)
	}
	searches := state.searches()
	if len(searches) < 2 || searches[0].connectionID != searches[1].connectionID {
		t.Errorf("searches = %+v, want the referral connection reused", searches)
	}
}

func TestAuthenticateReusesSearchConnection(t *testing.T) {
	addr, state := startDirectory(t)
	client := newTestClient(t, addr, nil)

	for range 2 {
		if _, err := client.Authenticate(context.Background(), "alice", alicePass); err != nil {
			t.Fatalf("Authenticate() error = %v", err)
		}
	}

	searches := state.searches()
	if len(searches) != 2 {
		t.Fatalf("searches = %d, want 2", len(searches))
	}
	if searches[0].connectionID != searches[1].connectionID {
		t.Errorf("search connections = %d then %d, want reuse", searches[0].connectionID, searches[1].connectionID)
	}
}

func TestAuthenticateDiscardsConnectionAfterTransportError(t *testing.T) {
	addr, state := startDirectory(t)
	state.setSearchDelay(300 * time.Millisecond)
	client := newTestClient(t, addr, func(cfg *config.LDAPConfig) {
		cfg.RequestTimeout = 100 * time.Millisecond
	})

	if _, err := client.Authenticate(context.Background(), "alice", alicePass); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Authenticate() error = %v, want ErrUnavailable", err)
	}

	// A server restart would be the natural reproduction, but the test
	// server's Stop waits for open connections, so the timed-out connection
	// stands in for a connection the server has broken.
	state.setSearchDelay(0)
	if _, err := client.Authenticate(context.Background(), "alice", alicePass); err != nil {
		t.Fatalf("Authenticate() after transport error = %v, want a fresh connection", err)
	}

	searches := state.searches()
	if len(searches) < 2 {
		t.Fatalf("searches = %d, want at least 2", len(searches))
	}
	if searches[0].connectionID == searches[len(searches)-1].connectionID {
		t.Error("connection that failed mid-operation was reused")
	}
}

func TestAuthenticateTimeout(t *testing.T) {
	addr, state := startDirectory(t)
	state.setSearchDelay(300 * time.Millisecond)
	client := newTestClient(t, addr, func(cfg *config.LDAPConfig) {
		cfg.RequestTimeout = 100 * time.Millisecond
	})

	if _, err := client.Authenticate(context.Background(), "alice", alicePass); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Authenticate() error = %v, want ErrUnavailable", err)
	}
}

func TestAuthenticateAfterClose(t *testing.T) {
	addr, _ := startDirectory(t)
	client := newTestClient(t, addr, nil)
	client.Close()

	if _, err := client.Authenticate(context.Background(), "alice", alicePass); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Authenticate() error = %v, want ErrUnavailable", err)
	}
}

func TestAuthenticateConcurrent(t *testing.T) {
	addr, _ := startDirectory(t)
	client := newTestClient(t, addr, func(cfg *config.LDAPConfig) {
		cfg.PoolSize = 4
	})

	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 4 {
				if _, err := client.Authenticate(context.Background(), "alice", alicePass); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("Authenticate() error = %v", err)
	}
}

func TestAuthenticateUnavailable(t *testing.T) {
	client := newTestClient(t, freeAddr(t), nil)

	if _, err := client.Authenticate(context.Background(), "alice", alicePass); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Authenticate() error = %v, want ErrUnavailable", err)
	}
}

func TestReady(t *testing.T) {
	addr, state := startDirectory(t)
	client := newTestClient(t, addr, nil)

	if err := client.Ready(context.Background()); err != nil {
		t.Fatalf("Ready() error = %v", err)
	}
	searches := state.searches()
	if len(searches) != 1 || searches[0].filter != "(objectClass=*)" {
		t.Errorf("readiness searches = %+v", searches)
	}

	unavailable := newTestClient(t, freeAddr(t), nil)
	if err := unavailable.Ready(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Ready() error = %v, want ErrUnavailable", err)
	}
}

func TestBuildTLSConfigDefaults(t *testing.T) {
	tlsConfig, err := buildTLSConfig(config.LDAPConfig{}, "ldap.example.com")
	if err != nil {
		t.Fatalf("buildTLSConfig() error = %v", err)
	}
	if tlsConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %d, want TLS 1.2", tlsConfig.MinVersion)
	}
	if tlsConfig.ServerName != "ldap.example.com" {
		t.Errorf("ServerName = %q", tlsConfig.ServerName)
	}
	if tlsConfig.InsecureSkipVerify {
		t.Error("InsecureSkipVerify = true, want false by default")
	}
	if tlsConfig.RootCAs != nil {
		t.Error("RootCAs set, want the system pool")
	}
}

func TestBuildTLSConfigErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.pem")
	if _, err := buildTLSConfig(config.LDAPConfig{CAFile: missing}, "ldap.example.com"); err == nil {
		t.Error("buildTLSConfig() with a missing CA file error = nil, want error")
	}

	invalid := filepath.Join(t.TempDir(), "invalid.pem")
	if err := os.WriteFile(invalid, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildTLSConfig(config.LDAPConfig{CAFile: invalid}, "ldap.example.com"); err == nil {
		t.Error("buildTLSConfig() with a PEM without certificates error = nil, want error")
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func TestResultLabel(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, metrics.LDAPResultSuccess},
		{"invalid credentials", goldap.NewError(goldap.LDAPResultInvalidCredentials, errors.New("bad")), metrics.LDAPResultInvalidCredentials},
		{"deadline", context.DeadlineExceeded, metrics.LDAPResultTimeout},
		{"net timeout", timeoutError{}, metrics.LDAPResultTimeout},
		{"other", errors.New("boom"), metrics.LDAPResultError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resultLabel(tt.err); got != tt.want {
				t.Errorf("resultLabel(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

const (
	appDN     = "name=alice,app=ldap-auth," + baseDN
	appPass   = "apppassword"
	machineDN = "uid=machine,ou=services," + baseDN
	saToken   = "sa-token"
)

func TestAuthenticateApplicationPassword(t *testing.T) {
	addr, state := startDirectory(t)
	client := newTestClient(t, addr, func(cfg *config.LDAPConfig) {
		cfg.UserDNTemplate = "name={username},app=ldap-auth," + baseDN
	})

	if _, err := client.Authenticate(context.Background(), "alice", appPass); err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	binds := state.binds()
	if last := binds[len(binds)-1]; last.dn != appDN {
		t.Errorf("user bind DN = %q, want %q", last.dn, appDN)
	}

	if _, err := client.Authenticate(context.Background(), "alice", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("Authenticate() error = %v, want ErrInvalidCredentials", err)
	}
}

func TestAuthenticateServiceAccountToken(t *testing.T) {
	addr, state := startDirectory(t)
	client := newTestClient(t, addr, func(cfg *config.LDAPConfig) {
		cfg.TokenBindDN = "dn=token"
	})
	client.whoami = func(*goldap.Conn) (string, error) { return "dn:" + machineDN, nil }

	if _, err := client.Authenticate(context.Background(), "machine", saToken); err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}

	binds := state.binds()
	last := binds[len(binds)-1]
	if last.dn != "dn=token" || last.password != saToken {
		t.Errorf("last bind = %+v, want the token bind", last)
	}
	for _, attempt := range binds {
		if attempt.dn == machineDN {
			t.Errorf("bound as the service account DN: %+v", attempt)
		}
	}
}

func TestAuthenticateServiceAccountIdentityMismatch(t *testing.T) {
	addr, _ := startDirectory(t)
	client := newTestClient(t, addr, func(cfg *config.LDAPConfig) { cfg.TokenBindDN = "dn=token" })
	client.whoami = func(*goldap.Conn) (string, error) { return "dn:uid=other," + baseDN, nil }

	if _, err := client.Authenticate(context.Background(), "machine", saToken); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Authenticate() error = %v, want ErrInvalidCredentials", err)
	}
}

func TestAuthenticateServiceAccountWhoAmIError(t *testing.T) {
	addr, _ := startDirectory(t)
	client := newTestClient(t, addr, func(cfg *config.LDAPConfig) { cfg.TokenBindDN = "dn=token" })
	client.whoami = func(*goldap.Conn) (string, error) { return "", errors.New("unsupported") }

	if _, err := client.Authenticate(context.Background(), "machine", saToken); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Authenticate() error = %v, want ErrUnavailable", err)
	}
}

func TestAuthenticateServiceAccountWrongToken(t *testing.T) {
	addr, _ := startDirectory(t)
	client := newTestClient(t, addr, func(cfg *config.LDAPConfig) { cfg.TokenBindDN = "dn=token" })
	client.whoami = func(*goldap.Conn) (string, error) { return "dn:" + machineDN, nil }

	if _, err := client.Authenticate(context.Background(), "machine", "wrong-token"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Authenticate() error = %v, want ErrInvalidCredentials", err)
	}
}

func TestIdentityMatches(t *testing.T) {
	entry := directoryEntry{User: User{Username: "machine", DN: machineDN}}

	tests := []struct {
		authzID string
		want    bool
	}{
		{"dn:" + machineDN, true},
		{machineDN, true},
		{"dn:" + strings.ToUpper(machineDN), true},
		{"u:machine@idm.example.com", true},
		{"u: machine@idm.example.com", true},
		{"u:machine", true},
		{"dn:uid=other," + baseDN, false},
		{"u:someone@idm.example.com", false},
		{"garbage", false},
	}
	for _, tt := range tests {
		if got := identityMatches(tt.authzID, entry); got != tt.want {
			t.Errorf("identityMatches(%q) = %v, want %v", tt.authzID, got, tt.want)
		}
	}
}
