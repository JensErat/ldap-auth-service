// SPDX-License-Identifier: Apache-2.0

// Package version carries build-time version information.
package version

// Version and Revision are injected at build time via -ldflags.
var (
	Version  = "dev"
	Revision = "unknown"
)

// String returns a human-readable version string.
func String() string {
	return Version + " (" + Revision + ")"
}
