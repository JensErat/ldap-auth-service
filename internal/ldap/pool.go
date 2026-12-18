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

// pool keeps service-bound LDAP connections for reuse. A slot is held for
// every connection handed out, so at most size connections exist at once.
type pool struct {
	dial        func(context.Context) (*goldap.Conn, error)
	idleTimeout time.Duration
	idle        chan *pooledConn
	slots       chan struct{}
	closed      chan struct{}
	closeOnce   sync.Once
}

func newPool(size int, idleTimeout time.Duration, dial func(context.Context) (*goldap.Conn, error)) *pool {
	return &pool{
		dial:        dial,
		idleTimeout: idleTimeout,
		idle:        make(chan *pooledConn, size),
		slots:       make(chan struct{}, size),
		closed:      make(chan struct{}),
	}
}

func (p *pool) get(ctx context.Context) (*goldap.Conn, error) {
	select {
	case p.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.closed:
		return nil, ErrPoolClosed
	}

	select {
	case pc := <-p.idle:
		if time.Since(pc.since) < p.idleTimeout && !pc.conn.IsClosing() {
			return pc.conn, nil
		}
		_ = pc.conn.Close()
	case <-p.closed:
		<-p.slots
		return nil, ErrPoolClosed
	default:
	}

	conn, err := p.dial(ctx)
	if err != nil {
		<-p.slots
		return nil, err
	}
	return conn, nil
}

func (p *pool) put(conn *goldap.Conn) {
	if conn == nil {
		<-p.slots
		return
	}
	if conn.IsClosing() {
		_ = conn.Close()
		<-p.slots
		return
	}

	select {
	case <-p.closed:
		_ = conn.Close()
		<-p.slots
		return
	default:
	}

	select {
	case p.idle <- &pooledConn{conn: conn, since: time.Now()}:
	default:
		_ = conn.Close()
		<-p.slots
	}
}

func (p *pool) close() {
	p.closeOnce.Do(func() { close(p.closed) })
	for {
		select {
		case pc := <-p.idle:
			_ = pc.conn.Close()
			<-p.slots
		default:
			return
		}
	}
}
