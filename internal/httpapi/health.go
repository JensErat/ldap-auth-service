// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"
)

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, "ok")
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if err := s.ready.check(r.Context(), s.authenticator.Ready); err != nil {
		s.metrics.LDAPReady.Set(0)
		s.logger.WarnContext(r.Context(), "ldap readiness check failed", "error", err)
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	s.metrics.LDAPReady.Set(1)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, "ok")
}

// readyCache caches readiness probe results for a short time so that
// Kubernetes probes do not hammer the directory.
type readyCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	checked time.Time
	err     error
}

func (c *readyCache) check(ctx context.Context, probe func(context.Context) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.checked.IsZero() && time.Since(c.checked) < c.ttl {
		return c.err
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	c.err = probe(ctx)
	c.checked = time.Now()
	return c.err
}
