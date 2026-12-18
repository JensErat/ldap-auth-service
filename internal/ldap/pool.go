// SPDX-License-Identifier: Apache-2.0

package ldap

import (
	"context"
	"errors"
	"sync"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// ErrPoolClosed is returned when the pool has been shut down.
var ErrPoolClosed = errors.New("ldap connection pool closed")

type pooledConn struct {
	conn  *goldap.Conn
	since time.Time
}

// pool keeps service-bound LDAP connections for reuse. open counts all
// connections owned by the pool (idle and checked out) and is capped at max.
//
// Acquire-time validation only detects client-side closes and idle expiry; it
// cannot see a connection the server has closed or one that failed
// mid-operation. Callers therefore close a connection after a transport error
// so that put discards it.
type pool struct {
	dial        func(context.Context) (*goldap.Conn, error)
	idleTimeout time.Duration
	max         int

	mu     sync.Mutex
	idle   []*pooledConn
	open   int
	closed bool
	wake   chan struct{}
	done   chan struct{}
}

func newPool(size int, idleTimeout time.Duration, dial func(context.Context) (*goldap.Conn, error)) *pool {
	return &pool{
		dial:        dial,
		idleTimeout: idleTimeout,
		max:         size,
		wake:        make(chan struct{}),
		done:        make(chan struct{}),
	}
}

func (p *pool) get(ctx context.Context) (*goldap.Conn, error) {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, ErrPoolClosed
		}

		for len(p.idle) > 0 {
			last := len(p.idle) - 1
			pc := p.idle[last]
			p.idle = p.idle[:last]
			if time.Since(pc.since) < p.idleTimeout && !pc.conn.IsClosing() {
				p.mu.Unlock()
				return pc.conn, nil
			}
			_ = pc.conn.Close()
			p.open--
		}

		if p.open < p.max {
			p.open++
			p.mu.Unlock()

			conn, err := p.dial(ctx)
			if err != nil {
				p.mu.Lock()
				p.open--
				p.signalLocked()
				p.mu.Unlock()
				return nil, err
			}
			return conn, nil
		}

		wake := p.wake
		p.mu.Unlock()

		select {
		case <-wake:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-p.done:
			return nil, ErrPoolClosed
		}
	}
}

func (p *pool) put(conn *goldap.Conn) {
	if conn == nil {
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed || conn.IsClosing() {
		_ = conn.Close()
		p.open--
		p.signalLocked()
		return
	}

	p.idle = append(p.idle, &pooledConn{conn: conn, since: time.Now()})
	p.signalLocked()
}

func (p *pool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return
	}
	p.closed = true
	for _, pc := range p.idle {
		_ = pc.conn.Close()
		p.open--
	}
	p.idle = nil
	close(p.done)
	p.signalLocked()
}

// signalLocked wakes all waiters. Callers must hold p.mu.
func (p *pool) signalLocked() {
	close(p.wake)
	p.wake = make(chan struct{})
}
