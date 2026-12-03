package pamroger

import (
	"bytes"
	_ "embed"
)

//go:embed roger-callback-shell.sh
var callbackShell []byte

// IsPackagedCallbackShell reports whether data matches the fixed-action shell
// distributed with the PAM bundle.
func IsPackagedCallbackShell(data []byte) bool {
	return bytes.Equal(data, callbackShell)
}
