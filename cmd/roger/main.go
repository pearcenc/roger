// Command roger enrolls requesters and requests phone-approved SSH access.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/joshpearce/roger/internal/rogercli"
)

func main() {
	syscall.Umask(0077)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	code := rogercli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
