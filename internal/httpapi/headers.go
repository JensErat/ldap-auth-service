// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"unicode/utf8"
)

// maxHeaderValue bounds values copied from the directory into response
// headers.
const maxHeaderValue = 4096

// sanitizeHeaderValue reports whether v can safely be emitted as an HTTP
// header value. It rejects empty values, invalid UTF-8, control characters and
// oversized input.
func sanitizeHeaderValue(v string) (string, bool) {
	if v == "" || len(v) > maxHeaderValue || !utf8.ValidString(v) {
		return "", false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	return v, true
}
