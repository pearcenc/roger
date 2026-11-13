// Command mint is the M0 entry-point scaffold.
package main

import (
	"os"

	"github.com/joshpearce/rogers/internal/command"
)

func main() {
	os.Exit(command.Run("mint", os.Args[1:], os.Stdout, os.Stderr))
}
