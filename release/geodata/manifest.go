// Package geodata supplies the same checksums used by release/geodata.sh.
package geodata

import _ "embed"

// SHA256SUMS describes the uncompressed files. Do not embed the databases.
//
//go:embed SHA256SUMS
var SHA256SUMS string
