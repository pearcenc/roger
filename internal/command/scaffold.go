// Package command provides the entry points for the M0 command scaffolds.
package command

import (
	"fmt"
	"io"
)

// Run reports unavailable functionality instead of accepting an access request.
func Run(name string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		if _, err := fmt.Fprintf(stdout, "%s: repository scaffold; commands are not implemented yet.\n", name); err != nil {
			return 1
		}
		return 0
	}
	if _, err := fmt.Fprintf(stderr, "%s: not implemented (M0 scaffold); see docs/spec/00-overview.md.\n", name); err != nil {
		return 1
	}
	return 1
}
