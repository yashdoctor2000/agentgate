// Package policies carries the default policy inside the binary, so a user
// who downloads one file still gets working rules.
package policies

import _ "embed"

// Default is the contents of default.json.
//
//go:embed default.json
var Default []byte
