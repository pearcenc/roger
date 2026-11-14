// Command roger-broker serves the authenticated phone approval queue.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/joshpearce/roger/internal/broker"
)

func main() {
	syscall.Umask(0077)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	code := broker.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
