// Command roger-pam handles macOS sudo authentication attempts.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/joshpearce/roger/internal/pamroger"
	"github.com/joshpearce/roger/internal/version"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println(version.String())
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--check-settings" {
		if err := pamroger.CheckInstallSettings(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "roger-pam:", err)
			os.Exit(1)
		}
		return
	}
	syscall.Umask(0077)
	if err := os.Chdir("/"); err != nil {
		os.Exit(1)
	}
	executable, err := os.Executable()
	if err != nil {
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	err = pamroger.Run(ctx, executable, os.Args[1:])
	stop()
	if err != nil {
		pamroger.WriteFailureDiagnostic(err)
		os.Exit(1)
	}
}
