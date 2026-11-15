// Package version supplies the source release version for Roger's binaries.
package version

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var release string

func String() string { return strings.TrimSpace(release) }
