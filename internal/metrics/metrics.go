// SPDX-License-Identifier: Apache-2.0

// Package metrics defines the Prometheus instrumentation of the service.
package metrics

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Namespace prefixes every metric.
const Namespace = "ldap_auth"

// Results reported by the /auth endpoint.
const (
	ResultOK                  = "ok"
	ResultDeniedCredentials   = "denied_credentials" //nolint:gosec // metric label value, not a credential.
	ResultDeniedAuthorization = "denied_authorization"
	ResultLDAPUnavailable     = "ldap_unavailable"
	ResultBadRequest          = "bad_request"
	ResultRateLimited         = "rate_limited"
	ResultInternalError       = "internal_error"
)

// LDAP operation results.
const (
	LDAPResultSuccess            = "success"
	LDAPResultInvalidCredentials = "invalid_credentials" //nolint:gosec // metric label value, not a credential.
	LDAPResultTimeout            = "timeout"
	LDAPResultError              = "error"
)

// Metrics bundles all collectors of the service.
type Metrics struct {
	Requests              *prometheus.CounterVec
	RequestDuration       *prometheus.HistogramVec
	LDAPOperations        *prometheus.CounterVec
	LDAPOperationDuration *prometheus.HistogramVec
	LDAPReady             prometheus.Gauge
	Inflight              prometheus.Gauge
	BuildInfo             *prometheus.GaugeVec
	ConfigInfo            *prometheus.GaugeVec
}

// NewRegistry returns the registry used by the service, including the Go and
// process collectors.
func NewRegistry() *prometheus.Registry {
	registry := prometheus.NewRegistry()
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	return registry
}

// New registers and returns the service collectors.
func New(registerer prometheus.Registerer, version, revision, goVersion string) *Metrics {
	m := &Metrics{
		Requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "requests_total",
			Help:      "Total number of forward-auth decisions by result.",
		}, []string{"result"}),
		RequestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: Namespace,
			Name:      "request_duration_seconds",
			Help:      "Duration of forward-auth decisions by result.",
			Buckets:   prometheus.DefBuckets,
		}, []string{"result"}),
		LDAPOperations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "ldap_operations_total",
			Help:      "Total number of LDAP operations by operation and result.",
		}, []string{"operation", "result"}),
		LDAPOperationDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: Namespace,
			Name:      "ldap_operation_duration_seconds",
			Help:      "Duration of LDAP operations by operation.",
			Buckets:   prometheus.DefBuckets,
		}, []string{"operation"}),
		LDAPReady: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: Namespace,
			Name:      "ldap_ready",
			Help:      "Whether the last LDAP readiness check succeeded (1) or not (0).",
		}),
		Inflight: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: Namespace,
			Name:      "inflight_requests",
			Help:      "Number of forward-auth requests currently being processed.",
		}),
		BuildInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: Namespace,
			Name:      "build_info",
			Help:      "Build information of the running binary.",
		}, []string{"version", "revision", "go_version"}),
		ConfigInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: Namespace,
			Name:      "config_info",
			Help:      "Non-secret configuration summary.",
		}, []string{"tls", "starttls", "insecure_skip_verify", "authorization_filter_enabled"}),
	}

	registerer.MustRegister(
		m.Requests,
		m.RequestDuration,
		m.LDAPOperations,
		m.LDAPOperationDuration,
		m.LDAPReady,
		m.Inflight,
		m.BuildInfo,
		m.ConfigInfo,
	)

	m.BuildInfo.WithLabelValues(version, revision, goVersion).Set(1)

	return m
}

// SetConfigInfo exports the non-secret configuration summary.
func (m *Metrics) SetConfigInfo(ldapTLS, startTLS, insecureSkipVerify, authorizationFilter bool) {
	m.ConfigInfo.WithLabelValues(
		boolLabel(ldapTLS),
		boolLabel(startTLS),
		boolLabel(insecureSkipVerify),
		boolLabel(authorizationFilter),
	).Set(1)
}

// ObserveAuth records a forward-auth decision.
func (m *Metrics) ObserveAuth(result string, duration time.Duration) {
	m.Requests.WithLabelValues(result).Inc()
	m.RequestDuration.WithLabelValues(result).Observe(duration.Seconds())
}

// ObserveLDAPOperation records an LDAP operation.
func (m *Metrics) ObserveLDAPOperation(operation, result string, duration time.Duration) {
	m.LDAPOperations.WithLabelValues(operation, result).Inc()
	m.LDAPOperationDuration.WithLabelValues(operation).Observe(duration.Seconds())
}

// Handler returns the Prometheus exposition handler for registry.
func Handler(registry *prometheus.Registry) http.Handler {
	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
}

func boolLabel(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
