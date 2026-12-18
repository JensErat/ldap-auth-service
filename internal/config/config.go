// SPDX-License-Identifier: Apache-2.0

// Package config loads and validates the service configuration.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Defaults for all optional settings.
const (
	defaultListenAddr      = ":8080"
	defaultMetricsAddr     = ":9090"
	defaultAuthRealm       = "Restricted"
	defaultLogLevel        = "info"
	defaultLogFormat       = "json"
	defaultShutdownTimeout = 10 * time.Second

	defaultUserFilter        = "({username_attribute}={username})"
	defaultUsernameAttribute = "uid"
	defaultFullNameAttribute = "cn"
	defaultDialTimeout       = 5 * time.Second
	defaultRequestTimeout    = 10 * time.Second
	defaultPoolSize          = 5
	defaultPoolIdleTimeout   = 60 * time.Second
)

// Config is the complete runtime configuration.
type Config struct {
	ListenAddr      string
	MetricsAddr     string
	AuthRealm       string
	LogLevel        string
	LogFormat       string
	TrustedProxies  []string
	RateLimitRPS    float64
	RateLimitBurst  int
	ShutdownTimeout time.Duration
	LDAP            LDAPConfig
}

// LDAPConfig groups all directory-related settings.
type LDAPConfig struct {
	URL                 string
	StartTLS            bool
	AllowPlaintext      bool
	CAFile              string
	InsecureSkipVerify  bool
	BindDN              string
	BindPassword        string
	BaseDN              string
	UserFilter          string
	UsernameAttribute   string
	FullNameAttribute   string
	AuthorizationFilter string
	// UserDNTemplate, when set, is the DN used to bind a person instead of the
	// DN found by the user search. It must contain {username}, which is
	// escaped as a DN component. This is how Kanidm application passwords are
	// bound (e.g. user={username},app=ldap-auth,dc=example,dc=com).
	UserDNTemplate string
	// TokenBindDN, when set, enables service-account authentication: the
	// entry is bound as this DN with the presented secret, and the identity
	// returned by WhoAmI must match the searched entry. Kanidm uses dn=token.
	TokenBindDN string
	// Referrals is accepted for forward compatibility; go-ldap does not chase
	// referrals, so they are never followed (the fail-closed default).
	Referrals      bool
	DialTimeout    time.Duration
	RequestTimeout time.Duration
	// PoolSize also caps concurrent /auth requests: a search connection is
	// held for the whole authentication.
	PoolSize        int
	PoolIdleTimeout time.Duration
}

type lookupFunc func(string) (string, bool)

// Load reads the configuration from the process environment.
func Load() (Config, error) {
	return load(os.LookupEnv)
}

func load(lookup lookupFunc) (Config, error) {
	cfg := Config{
		ListenAddr:      defaultListenAddr,
		MetricsAddr:     defaultMetricsAddr,
		AuthRealm:       defaultAuthRealm,
		LogLevel:        defaultLogLevel,
		LogFormat:       defaultLogFormat,
		ShutdownTimeout: defaultShutdownTimeout,
		LDAP: LDAPConfig{
			UserFilter:        defaultUserFilter,
			UsernameAttribute: defaultUsernameAttribute,
			FullNameAttribute: defaultFullNameAttribute,
			DialTimeout:       defaultDialTimeout,
			RequestTimeout:    defaultRequestTimeout,
			PoolSize:          defaultPoolSize,
			PoolIdleTimeout:   defaultPoolIdleTimeout,
		},
	}

	p := &parser{lookup: lookup}
	p.str("LISTEN_ADDR", &cfg.ListenAddr)
	p.str("METRICS_ADDR", &cfg.MetricsAddr)
	p.str("AUTH_REALM", &cfg.AuthRealm)
	p.str("LOG_LEVEL", &cfg.LogLevel)
	p.str("LOG_FORMAT", &cfg.LogFormat)
	p.float("RATE_LIMIT_RPS", &cfg.RateLimitRPS)
	p.integer("RATE_LIMIT_BURST", &cfg.RateLimitBurst)
	p.duration("SHUTDOWN_TIMEOUT", &cfg.ShutdownTimeout)

	if v, ok := lookup("TRUSTED_PROXIES"); ok && v != "" {
		for _, entry := range strings.Split(v, ",") {
			if entry = strings.TrimSpace(entry); entry != "" {
				cfg.TrustedProxies = append(cfg.TrustedProxies, entry)
			}
		}
	}

	p.str("LDAP_URL", &cfg.LDAP.URL)
	p.boolean("LDAP_STARTTLS", &cfg.LDAP.StartTLS)
	p.boolean("LDAP_ALLOW_PLAINTEXT", &cfg.LDAP.AllowPlaintext)
	p.str("LDAP_CA_FILE", &cfg.LDAP.CAFile)
	p.boolean("LDAP_INSECURE_SKIP_VERIFY", &cfg.LDAP.InsecureSkipVerify)
	p.str("LDAP_BIND_DN", &cfg.LDAP.BindDN)
	p.str("LDAP_BIND_PASSWORD", &cfg.LDAP.BindPassword)
	p.str("LDAP_BASE_DN", &cfg.LDAP.BaseDN)
	p.str("LDAP_USER_FILTER", &cfg.LDAP.UserFilter)
	p.str("LDAP_USERNAME_ATTRIBUTE", &cfg.LDAP.UsernameAttribute)
	p.str("LDAP_FULLNAME_ATTRIBUTE", &cfg.LDAP.FullNameAttribute)
	p.str("LDAP_AUTHORIZATION_FILTER", &cfg.LDAP.AuthorizationFilter)
	p.str("LDAP_USER_DN_TEMPLATE", &cfg.LDAP.UserDNTemplate)
	p.str("LDAP_TOKEN_BIND_DN", &cfg.LDAP.TokenBindDN)
	p.boolean("LDAP_REFERRALS", &cfg.LDAP.Referrals)
	p.duration("LDAP_DIAL_TIMEOUT", &cfg.LDAP.DialTimeout)
	p.duration("LDAP_REQUEST_TIMEOUT", &cfg.LDAP.RequestTimeout)
	p.integer("LDAP_POOL_SIZE", &cfg.LDAP.PoolSize)
	p.duration("LDAP_POOL_IDLE_TIMEOUT", &cfg.LDAP.PoolIdleTimeout)

	if file, ok := lookup("LDAP_BIND_PASSWORD_FILE"); ok && file != "" {
		if cfg.LDAP.BindPassword != "" {
			p.errs = append(p.errs, errors.New("LDAP_BIND_PASSWORD and LDAP_BIND_PASSWORD_FILE are mutually exclusive"))
		}
		data, err := os.ReadFile(file) //nolint:gosec // the password file path is operator-supplied configuration.
		if err != nil {
			p.errs = append(p.errs, fmt.Errorf("LDAP_BIND_PASSWORD_FILE: %w", err))
		} else {
			cfg.LDAP.BindPassword = strings.TrimRight(string(data), "\r\n")
		}
	}

	p.errs = append(p.errs, cfg.Validate())

	return cfg, errors.Join(p.errs...)
}

// Validate checks the configuration for consistency.
func (c Config) Validate() error {
	var errs []error

	if c.ListenAddr == "" {
		errs = append(errs, errors.New("LISTEN_ADDR must not be empty"))
	}
	if err := validateRealm(c.AuthRealm); err != nil {
		errs = append(errs, err)
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(c.LogLevel)); err != nil {
		errs = append(errs, fmt.Errorf("LOG_LEVEL: %w", err))
	}
	if c.LogFormat != "json" && c.LogFormat != "text" {
		errs = append(errs, fmt.Errorf("LOG_FORMAT must be json or text, got %q", c.LogFormat))
	}
	for _, cidr := range c.TrustedProxies {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			errs = append(errs, fmt.Errorf("TRUSTED_PROXIES entry %q: %w", cidr, err))
		}
	}
	if c.RateLimitRPS < 0 {
		errs = append(errs, errors.New("RATE_LIMIT_RPS must not be negative"))
	}
	if c.RateLimitBurst < 0 {
		errs = append(errs, errors.New("RATE_LIMIT_BURST must not be negative"))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("SHUTDOWN_TIMEOUT must be positive"))
	}

	errs = append(errs, c.LDAP.Validate())

	return errors.Join(errs...)
}

// Validate checks the LDAP settings for consistency.
func (l LDAPConfig) Validate() error {
	var errs []error

	if l.URL == "" {
		errs = append(errs, errors.New("LDAP_URL is required"))
	} else if err := l.validateURL(); err != nil {
		errs = append(errs, err)
	}

	if l.CAFile != "" {
		info, err := os.Stat(l.CAFile)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("LDAP_CA_FILE: %w", err))
		case info.IsDir():
			errs = append(errs, fmt.Errorf("LDAP_CA_FILE %q is a directory", l.CAFile))
		}
	}

	if (l.BindDN == "") != (l.BindPassword == "") {
		errs = append(errs, errors.New("LDAP_BIND_DN and LDAP_BIND_PASSWORD must be set together"))
	}
	if l.BaseDN == "" {
		errs = append(errs, errors.New("LDAP_BASE_DN is required"))
	}
	if l.UsernameAttribute == "" {
		errs = append(errs, errors.New("LDAP_USERNAME_ATTRIBUTE must not be empty"))
	}
	if l.FullNameAttribute == "" {
		errs = append(errs, errors.New("LDAP_FULLNAME_ATTRIBUTE must not be empty"))
	}

	if !strings.Contains(l.UserFilter, "{username}") {
		errs = append(errs, errors.New("LDAP_USER_FILTER must contain {username}"))
	}
	if err := validateFilter("LDAP_USER_FILTER", l.UserFilter, l.UsernameAttribute, l.FullNameAttribute); err != nil {
		errs = append(errs, err)
	}
	if l.AuthorizationFilter != "" {
		if err := validateFilter("LDAP_AUTHORIZATION_FILTER", l.AuthorizationFilter, l.UsernameAttribute, l.FullNameAttribute); err != nil {
			errs = append(errs, err)
		}
	}
	if l.UserDNTemplate != "" {
		if err := validateDNTemplate("LDAP_USER_DN_TEMPLATE", l.UserDNTemplate); err != nil {
			errs = append(errs, err)
		}
	}
	if l.TokenBindDN != "" {
		if _, err := ldap.ParseDN(l.TokenBindDN); err != nil {
			errs = append(errs, fmt.Errorf("LDAP_TOKEN_BIND_DN is not a valid DN: %w", err))
		}
	}

	if l.DialTimeout <= 0 {
		errs = append(errs, errors.New("LDAP_DIAL_TIMEOUT must be positive"))
	}
	if l.RequestTimeout <= 0 {
		errs = append(errs, errors.New("LDAP_REQUEST_TIMEOUT must be positive"))
	}
	if l.PoolSize < 1 {
		errs = append(errs, errors.New("LDAP_POOL_SIZE must be at least 1"))
	}
	if l.PoolIdleTimeout <= 0 {
		errs = append(errs, errors.New("LDAP_POOL_IDLE_TIMEOUT must be positive"))
	}

	return errors.Join(errs...)
}

// UsesTLS reports whether the LDAP URL uses LDAPS.
func (l LDAPConfig) UsesTLS() bool {
	u, err := url.Parse(l.URL)
	return err == nil && u.Scheme == "ldaps"
}

// RenderUserFilter substitutes the username, escaped for use in an LDAP
// filter.
func (l LDAPConfig) RenderUserFilter(username string) string {
	return strings.ReplaceAll(
		renderTemplate(l.UserFilter, l.UsernameAttribute, l.FullNameAttribute),
		"{username}",
		ldap.EscapeFilter(username),
	)
}

// RenderAuthorizationFilter substitutes the username into the authorization
// filter, escaped for LDAP. It returns an empty string when no filter is
// configured.
func (l LDAPConfig) RenderAuthorizationFilter(username string) string {
	if l.AuthorizationFilter == "" {
		return ""
	}
	return strings.ReplaceAll(
		renderTemplate(l.AuthorizationFilter, l.UsernameAttribute, l.FullNameAttribute),
		"{username}",
		ldap.EscapeFilter(username),
	)
}

// RenderUserDNTemplate substitutes the username into the bind DN template,
// escaped as a DN component. It returns an empty string when no template is
// configured.
func (l LDAPConfig) RenderUserDNTemplate(username string) string {
	if l.UserDNTemplate == "" {
		return ""
	}
	return strings.ReplaceAll(l.UserDNTemplate, "{username}", ldap.EscapeDN(username))
}

func (l LDAPConfig) validateURL() error {
	u, err := url.Parse(l.URL)
	if err != nil {
		return fmt.Errorf("LDAP_URL: %w", err)
	}
	switch u.Scheme {
	case "ldap", "ldaps":
	default:
		return fmt.Errorf("LDAP_URL: unsupported scheme %q (want ldap or ldaps)", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("LDAP_URL: host is required")
	}
	if u.User != nil {
		return errors.New("LDAP_URL: credentials must not be embedded in the URL")
	}
	if u.Path != "" && u.Path != "/" {
		return errors.New("LDAP_URL: must not contain a path")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("LDAP_URL: must not contain a query or fragment")
	}
	if l.StartTLS && u.Scheme == "ldaps" {
		return errors.New("LDAP_STARTTLS cannot be combined with an ldaps:// URL")
	}
	if u.Scheme == "ldap" && !l.StartTLS && !l.AllowPlaintext {
		return errors.New("plaintext LDAP is disabled: use ldaps://, enable LDAP_STARTTLS, or set LDAP_ALLOW_PLAINTEXT=true")
	}
	return nil
}

func validateRealm(realm string) error {
	if realm == "" {
		return errors.New("AUTH_REALM must not be empty")
	}
	for _, r := range realm {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' {
			return fmt.Errorf("AUTH_REALM contains invalid character %q", r)
		}
	}
	return nil
}

// Unknown placeholders are rejected at startup so typos fail loudly instead
// of silently matching nothing. Literal braces in filter values must be
// escaped as \7b / \7d (RFC 4515).
var placeholderPattern = regexp.MustCompile(`\{[a-zA-Z0-9_]{1,64}\}`)

func validateFilter(name, template, usernameAttribute, fullNameAttribute string) error {
	rendered := renderTemplate(template, usernameAttribute, fullNameAttribute)
	rendered = strings.ReplaceAll(rendered, "{username}", ldap.EscapeFilter("probe"))
	if match := placeholderPattern.FindString(rendered); match != "" {
		return fmt.Errorf("%s contains unknown placeholder %s", name, match)
	}
	if _, err := ldap.CompileFilter(rendered); err != nil {
		return fmt.Errorf("%s is not a valid LDAP filter: %w", name, err)
	}
	return nil
}

func renderTemplate(template, usernameAttribute, fullNameAttribute string) string {
	template = strings.ReplaceAll(template, "{username_attribute}", usernameAttribute)
	return strings.ReplaceAll(template, "{fullname_attribute}", fullNameAttribute)
}

func validateDNTemplate(name, template string) error {
	if !strings.Contains(template, "{username}") {
		return fmt.Errorf("%s must contain {username}", name)
	}
	rendered := strings.ReplaceAll(template, "{username}", ldap.EscapeDN("probe"))
	if match := placeholderPattern.FindString(rendered); match != "" {
		return fmt.Errorf("%s contains unknown placeholder %s", name, match)
	}
	if _, err := ldap.ParseDN(rendered); err != nil {
		return fmt.Errorf("%s is not a valid DN: %w", name, err)
	}
	return nil
}

type parser struct {
	lookup lookupFunc
	errs   []error
}

func (p *parser) str(key string, dst *string) {
	if v, ok := p.lookup(key); ok {
		*dst = v
	}
}

func (p *parser) boolean(key string, dst *bool) {
	v, ok := p.lookup(key)
	if !ok {
		return
	}
	parsed, err := strconv.ParseBool(v)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("%s: %w", key, err))
		return
	}
	*dst = parsed
}

func (p *parser) duration(key string, dst *time.Duration) {
	v, ok := p.lookup(key)
	if !ok {
		return
	}
	parsed, err := time.ParseDuration(v)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("%s: %w", key, err))
		return
	}
	*dst = parsed
}

func (p *parser) integer(key string, dst *int) {
	v, ok := p.lookup(key)
	if !ok {
		return
	}
	parsed, err := strconv.Atoi(v)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("%s: %w", key, err))
		return
	}
	*dst = parsed
}

func (p *parser) float(key string, dst *float64) {
	v, ok := p.lookup(key)
	if !ok {
		return
	}
	parsed, err := strconv.ParseFloat(v, 64)
	if err != nil {
		p.errs = append(p.errs, fmt.Errorf("%s: %w", key, err))
		return
	}
	*dst = parsed
}
