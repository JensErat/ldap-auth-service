// SPDX-License-Identifier: Apache-2.0

// Package ldap defines the authentication contract used by the HTTP layer.
package ldap

import (
	"context"
	"errors"
)

// User is the identity established by a successful LDAP authentication.
type User struct {
	Username string
	FullName string
	DN       string
}

// Authenticator verifies credentials against a directory.
type Authenticator interface {
	// Authenticate returns the user for valid credentials. It returns
	// ErrInvalidCredentials, ErrNotAuthorized, ErrUnavailable or
	// ErrAmbiguousUser on failure.
	Authenticate(ctx context.Context, username, password string) (User, error)
	// Ready reports whether the directory is reachable.
	Ready(ctx context.Context) error
}

var (
	// ErrInvalidCredentials means the username or password was rejected.
	ErrInvalidCredentials = errors.New("invalid credentials")
	// ErrNotAuthorized means the credentials were valid but an
	// authorization filter did not match.
	ErrNotAuthorized = errors.New("not authorized")
	// ErrUnavailable means the directory could not be reached.
	ErrUnavailable = errors.New("ldap unavailable")
	// ErrAmbiguousUser means a search matched more than one entry.
	ErrAmbiguousUser = errors.New("ambiguous user")
)
