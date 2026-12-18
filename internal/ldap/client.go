// SPDX-License-Identifier: Apache-2.0

package ldap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/JensErat/ldap-auth-service/internal/config"
	"github.com/JensErat/ldap-auth-service/internal/metrics"
)

// Client authenticates users against an LDAP directory. Service-bound
// connections are pooled for searches; each user bind uses a fresh connection
// that is closed immediately afterwards.
type Client struct {
	cfg     config.LDAPConfig
	logger  *slog.Logger
	metrics *metrics.Metrics
	pool    *pool
	tls     *tls.Config
	// whoami is a seam for tests; production uses the LDAP WhoAmI operation.
	whoami func(*goldap.Conn) (string, error)
}

// NewClient builds an LDAP client and its service-bound connection pool.
func NewClient(cfg config.LDAPConfig, m *metrics.Metrics, logger *slog.Logger) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("parse LDAP URL: %w", err)
	}

	tlsConfig, err := buildTLSConfig(cfg, u.Hostname())
	if err != nil {
		return nil, err
	}

	if cfg.Referrals {
		logger.Warn("referral chasing is not supported; referrals are never followed")
	}

	c := &Client{
		cfg:     cfg,
		logger:  logger,
		metrics: m,
		tls:     tlsConfig,
	}
	c.whoami = func(conn *goldap.Conn) (string, error) {
		res, err := conn.WhoAmI(nil)
		if err != nil {
			return "", err
		}
		return res.AuthzID, nil
	}
	c.pool = newPool(cfg.PoolSize, cfg.PoolIdleTimeout, c.dialService)
	return c, nil
}

// Close releases all pooled connections.
func (c *Client) Close() {
	c.pool.close()
}

// Authenticate verifies username/password and applies the optional
// authorization filter.
//
// LDAP network operations are bounded by the configured dial and request
// timeouts; go-ldap v3 does not accept a context for them, so cancellation
// stops work between operations rather than aborting an in-flight one.
func (c *Client) Authenticate(ctx context.Context, username, password string) (User, error) {
	// An empty password would be an unauthenticated bind on many servers.
	if username == "" || password == "" {
		return User{}, ErrInvalidCredentials
	}

	conn, err := c.pool.get(ctx)
	if err != nil {
		return User{}, c.fail(ctx, "acquire connection", ErrUnavailable, err)
	}
	defer c.pool.put(conn)

	user, err := c.findUser(ctx, conn, username)
	if err != nil {
		return User{}, err
	}

	if err := c.bindIdentity(ctx, user, password); err != nil {
		return User{}, err
	}

	// Only reachable with valid credentials, so 403 cannot be used to
	// enumerate users.
	if err := c.authorize(ctx, conn, username, user.DN); err != nil {
		return User{}, err
	}

	return user.User, nil
}

// Ready reports whether the directory is reachable and the service account can
// bind, by issuing a base-object search against the configured base DN.
func (c *Client) Ready(ctx context.Context) error {
	conn, err := c.pool.get(ctx)
	if err != nil {
		return c.fail(ctx, "readiness", ErrUnavailable, err)
	}
	defer c.pool.put(conn)

	req := goldap.NewSearchRequest(
		c.cfg.BaseDN,
		goldap.ScopeBaseObject,
		goldap.NeverDerefAliases,
		1,
		c.searchTimeLimit(),
		false,
		"(objectClass=*)",
		[]string{"1.1"},
		nil,
	)

	start := time.Now()
	if _, err := conn.Search(req); err != nil {
		c.metrics.ObserveLDAPOperation("search", resultLabel(err), time.Since(start))
		_ = conn.Close() // the deferred put discards a closed connection
		return c.fail(ctx, "readiness search", ErrUnavailable, err)
	}
	c.metrics.ObserveLDAPOperation("search", metrics.LDAPResultSuccess, time.Since(start))
	return nil
}

// directoryEntry is a searched account plus the trait that decides how it
// authenticates.
type directoryEntry struct {
	User
	serviceAccount bool
}

func (c *Client) findUser(ctx context.Context, conn *goldap.Conn, username string) (directoryEntry, error) {
	req := goldap.NewSearchRequest(
		c.cfg.BaseDN,
		goldap.ScopeWholeSubtree,
		goldap.NeverDerefAliases,
		2,
		c.searchTimeLimit(),
		false,
		c.cfg.RenderUserFilter(username),
		[]string{c.cfg.UsernameAttribute, c.cfg.FullNameAttribute, "objectClass"},
		nil,
	)

	start := time.Now()
	res, err := conn.Search(req)
	if err != nil {
		c.metrics.ObserveLDAPOperation("search", resultLabel(err), time.Since(start))
		switch {
		case goldap.IsErrorWithCode(err, goldap.LDAPResultSizeLimitExceeded):
			return directoryEntry{}, ErrAmbiguousUser
		case goldap.IsErrorWithCode(err, goldap.LDAPResultReferral):
			// A referral-only response is a fail-closed "no match"; the
			// connection itself is healthy and stays in the pool.
			return directoryEntry{}, ErrInvalidCredentials
		}
		_ = conn.Close() // the deferred put discards a closed connection
		return directoryEntry{}, c.fail(ctx, "search user", ErrUnavailable, err)
	}
	c.metrics.ObserveLDAPOperation("search", metrics.LDAPResultSuccess, time.Since(start))

	switch len(res.Entries) {
	case 0:
		return directoryEntry{}, ErrInvalidCredentials
	case 1:
	default:
		return directoryEntry{}, ErrAmbiguousUser
	}

	entry := res.Entries[0]
	if entry.DN == "" {
		return directoryEntry{}, ErrInvalidCredentials
	}
	fullName := ""
	if values := entry.GetEqualFoldAttributeValues(c.cfg.FullNameAttribute); len(values) > 0 {
		fullName = values[0]
	}
	classes := append(
		entry.GetEqualFoldAttributeValues("objectClass"),
		entry.GetEqualFoldAttributeValues("class")...,
	)
	return directoryEntry{
		User: User{
			Username: username,
			FullName: fullName,
			DN:       entry.DN,
		},
		serviceAccount: hasClass(classes, "service_account"),
	}, nil
}

func (c *Client) bindUser(ctx context.Context, dn, password string) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return c.fail(ctx, "dial for user bind", ErrUnavailable, err)
	}
	defer conn.Close()

	start := time.Now()
	if err := conn.Bind(dn, password); err != nil {
		c.metrics.ObserveLDAPOperation("bind", resultLabel(err), time.Since(start))
		if goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidCredentials) {
			return ErrInvalidCredentials
		}
		return c.fail(ctx, "bind user", ErrUnavailable, err)
	}
	c.metrics.ObserveLDAPOperation("bind", metrics.LDAPResultSuccess, time.Since(start))
	return nil
}

// bindIdentity verifies the password for an entry. Service accounts use the
// token bind when configured; everyone else binds as the entry DN or the
// configured DN template (Kanidm application passwords).
func (c *Client) bindIdentity(ctx context.Context, entry directoryEntry, password string) error {
	if entry.serviceAccount && c.cfg.TokenBindDN != "" {
		return c.bindToken(ctx, entry, password)
	}
	dn := entry.DN
	if template := c.cfg.RenderUserDNTemplate(entry.Username); template != "" {
		dn = template
	}
	return c.bindUser(ctx, dn, password)
}

// bindToken binds the configured token DN with the presented secret and
// verifies with WhoAmI that the token belongs to the searched account.
func (c *Client) bindToken(ctx context.Context, entry directoryEntry, token string) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return c.fail(ctx, "dial for token bind", ErrUnavailable, err)
	}
	defer conn.Close()

	start := time.Now()
	if err := conn.Bind(c.cfg.TokenBindDN, token); err != nil {
		c.metrics.ObserveLDAPOperation("bind", resultLabel(err), time.Since(start))
		return c.fail(ctx, "bind token", tokenBindFailure(err), err)
	}
	c.metrics.ObserveLDAPOperation("bind", metrics.LDAPResultSuccess, time.Since(start))

	authzID, err := c.whoami(conn)
	if err != nil {
		return c.fail(ctx, "whoami", ErrUnavailable, err)
	}
	if !identityMatches(authzID, entry) {
		c.logger.DebugContext(ctx, "token identity does not match the requested account", "account", entry.Username)
		return ErrInvalidCredentials
	}
	return nil
}

func (c *Client) authorize(ctx context.Context, conn *goldap.Conn, username, dn string) error {
	filter := c.cfg.RenderAuthorizationFilter(username)
	if filter == "" {
		return nil
	}

	req := goldap.NewSearchRequest(
		dn,
		goldap.ScopeBaseObject,
		goldap.NeverDerefAliases,
		1,
		c.searchTimeLimit(),
		false,
		filter,
		[]string{"1.1"},
		nil,
	)

	start := time.Now()
	res, err := conn.Search(req)
	if err != nil {
		c.metrics.ObserveLDAPOperation("search", resultLabel(err), time.Since(start))
		_ = conn.Close() // the deferred put discards a closed connection
		return c.fail(ctx, "authorization search", ErrUnavailable, err)
	}
	c.metrics.ObserveLDAPOperation("search", metrics.LDAPResultSuccess, time.Since(start))

	if len(res.Entries) == 0 {
		return ErrNotAuthorized
	}
	return nil
}

func (c *Client) dial(ctx context.Context) (*goldap.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	start := time.Now()
	conn, err := goldap.DialURL(
		c.cfg.URL,
		goldap.DialWithDialer(&net.Dialer{Timeout: c.cfg.DialTimeout}),
		goldap.DialWithTLSConfig(c.tls),
	)
	if err != nil {
		c.metrics.ObserveLDAPOperation("connect", resultLabel(err), time.Since(start))
		return nil, fmt.Errorf("dial LDAP: %w", err)
	}
	c.metrics.ObserveLDAPOperation("connect", metrics.LDAPResultSuccess, time.Since(start))
	conn.SetTimeout(c.cfg.RequestTimeout)

	if c.cfg.StartTLS && !c.cfg.UsesTLS() {
		if err := conn.StartTLS(c.tls); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("start TLS: %w", err)
		}
	}
	return conn, nil
}

func (c *Client) dialService(ctx context.Context) (*goldap.Conn, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	if c.cfg.BindDN == "" {
		return conn, nil
	}

	start := time.Now()
	if err := conn.Bind(c.cfg.BindDN, c.cfg.BindPassword); err != nil {
		_ = conn.Close()
		c.metrics.ObserveLDAPOperation("bind", resultLabel(err), time.Since(start))
		return nil, fmt.Errorf("bind service account: %w", err)
	}
	c.metrics.ObserveLDAPOperation("bind", metrics.LDAPResultSuccess, time.Since(start))
	return conn, nil
}

// fail logs the detailed cause at debug level (LDAP server messages must not
// reach info logs) and returns an error wrapping the public sentinel.
func (c *Client) fail(ctx context.Context, operation string, kind, err error) error {
	c.logger.DebugContext(ctx, "ldap operation failed", "operation", operation, "error", err)
	return fmt.Errorf("%s: %w", operation, kind)
}

func (c *Client) searchTimeLimit() int {
	seconds := int(c.cfg.RequestTimeout / time.Second)
	if seconds < 1 {
		return 1
	}
	return seconds
}

// tokenBindFailure classifies a failed token bind: a server-side rejection is
// a credential failure, a transport problem is an outage. go-ldap uses result
// codes >= 2000 for client-side errors (network, encoding, ...).
func tokenBindFailure(err error) error {
	var ldapErr *goldap.Error
	if errors.As(err, &ldapErr) && ldapErr.ResultCode < 2000 {
		return ErrInvalidCredentials
	}
	return ErrUnavailable
}

func resultLabel(err error) string {
	switch {
	case err == nil:
		return metrics.LDAPResultSuccess
	case goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidCredentials):
		return metrics.LDAPResultInvalidCredentials
	case errors.Is(err, context.DeadlineExceeded):
		return metrics.LDAPResultTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return metrics.LDAPResultTimeout
	}
	return metrics.LDAPResultError
}

func buildTLSConfig(cfg config.LDAPConfig, serverName string) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: serverName,
		// The operator opted in explicitly; the service warns about it at startup.
		InsecureSkipVerify: cfg.InsecureSkipVerify, //nolint:gosec
	}
	if cfg.CAFile == "" {
		return tlsConfig, nil
	}

	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	pem, err := os.ReadFile(cfg.CAFile) //nolint:gosec // operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("read LDAP_CA_FILE: %w", err)
	}
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("LDAP_CA_FILE %q contains no usable certificates", cfg.CAFile)
	}
	tlsConfig.RootCAs = roots
	return tlsConfig, nil
}

// identityMatches reports whether a WhoAmI authzID identifies the entry.
func identityMatches(authzID string, entry directoryEntry) bool {
	id := strings.TrimSpace(authzID)
	id = strings.TrimSpace(strings.TrimPrefix(id, "dn:"))
	if name, ok := strings.CutPrefix(id, "u:"); ok {
		name = strings.TrimSpace(name)
		if sameDN(name, entry.DN) {
			return true
		}
		if at := strings.Index(name, "@"); at >= 0 {
			name = name[:at]
		}
		return strings.EqualFold(name, entry.Username)
	}
	return sameDN(id, entry.DN)
}

func sameDN(a, b string) bool {
	da, err := goldap.ParseDN(a)
	if err != nil {
		return false
	}
	db, err := goldap.ParseDN(b)
	if err != nil {
		return false
	}
	return strings.EqualFold(da.String(), db.String())
}

func hasClass(classes []string, want string) bool {
	want = normalizeClass(want)
	for _, class := range classes {
		if normalizeClass(class) == want {
			return true
		}
	}
	return false
}

// normalizeClass tolerates the underscore/case differences between directory
// schemas (service_account vs serviceaccount).
func normalizeClass(class string) string {
	return strings.ReplaceAll(strings.ToLower(class), "_", "")
}
