// SPDX-License-Identifier: Apache-2.0

package ldap

import "context"

// Unimplemented is a placeholder Authenticator used until the LDAP client
// lands. It always reports the directory as unavailable.
type Unimplemented struct{}

// Authenticate implements Authenticator.
func (Unimplemented) Authenticate(context.Context, string, string) (User, error) {
	return User{}, ErrUnavailable
}

// Ready implements Authenticator.
func (Unimplemented) Ready(context.Context) error {
	return ErrUnavailable
}
