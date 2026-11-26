package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
)

func runService(ctx context.Context, command, configPath string, stdout, stderr io.Writer) int {
	fail := func(err error) int { _, _ = fmt.Fprintln(stderr, "roger-broker:", err); return 1 }
	config, err := LoadConfig(configPath)
	if err != nil {
		return fail(err)
	}
	if err = executableSafe(); err != nil {
		return fail(err)
	}
	if command == "validate" {
		provider, err := loadPushProvider(config)
		if err != nil {
			return fail(err)
		}
		if provider != nil {
			provider.Close()
		}
		if _, err = fmt.Fprintln(stderr, "Configuration valid. Host trust must be installed separately."); err != nil {
			return fail(err)
		}
		return 0
	}
	store, err := Open(ctx, config.StateDir, config.BrokerID)
	if err != nil {
		return fail(err)
	}
	defer store.Close()
	switch command {
	case "serve":
		server, err := newServer(config, store, stdout, stderr)
		if err != nil {
			return fail(err)
		}
		if err = server.Serve(ctx); err != nil {
			return fail(err)
		}
		return 0
	default:
		return fail(errors.New("unknown command"))
	}
}
