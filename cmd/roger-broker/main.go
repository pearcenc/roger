// Command roger-broker is the M0 entry-point scaffold.
package main

import (
	"os"

	"github.com/joshpearce/roger/internal/command"
)

func main() {
	os.Exit(command.Run("roger-broker", os.Args[1:], os.Stdout, os.Stderr))
}
