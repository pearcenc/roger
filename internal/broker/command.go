package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/joshpearce/roger/internal/version"
)

// Run provides the service and local administration commands.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "--version" {
		if _, err := fmt.Fprintln(stdout, "roger-broker "+version.String()); err != nil {
			return 1
		}
		return 0
	}
	fail := func(err error) int { _, _ = fmt.Fprintln(stderr, "roger-broker:", err); return 1 }
	if len(args) < 1 {
		return fail(errors.New("use serve, pair, phone list/revoke, or config validate --config FILE"))
	}
	command := args[0]
	if command == "phone" {
		return runPhone(ctx, args[1:], stdout, stderr)
	}
	if command == "config" {
		if len(args) < 2 || args[1] != "validate" {
			return fail(errors.New("use config validate --config FILE"))
		}
		command = "validate"
		args = append([]string{command}, args[2:]...)
	} else if command != "serve" && command != "pair" {
		return fail(errors.New("unknown command"))
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "private broker config")
	window := flags.Duration("window", 10*time.Minute, "pairing window")
	if err := flags.Parse(args[1:]); err != nil {
		return 1
	}
	if flags.NArg() != 0 || *configPath == "" {
		return fail(errors.New("--config is required"))
	}
	config, err := LoadConfig(*configPath)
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
		registry, err := registryFromConfig(config)
		if err != nil {
			return fail(err)
		}
		server, err := newServer(config, registry, store, stdout, stderr)
		if err != nil {
			return fail(err)
		}
		if err = server.Serve(ctx); err != nil {
			return fail(err)
		}
		return 0
	case "pair":
		if *window < time.Second || *window > time.Hour {
			return fail(errors.New("window must be 1s to 1h"))
		}
		var entropy [16]byte
		if _, err = rand.Read(entropy[:]); err != nil {
			return fail(err)
		}
		id := hex.EncodeToString(entropy[:])
		deadline := time.Now().Add(*window)
		if _, err = store.write.ExecContext(ctx, "INSERT INTO setup_windows(id,expires) VALUES (?,?)", id, deadline.Unix()); err != nil {
			return fail(err)
		}
		defer func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = store.write.ExecContext(cleanup, "UPDATE setup_windows SET expires=0 WHERE id=? AND consumed=0", id)
		}()
		if _, err = fmt.Fprintln(stdout, "Pairing URL:", config.AdvertisedOrigin, "\nEnter this HTTPS origin in Roger Settings and register. The setup window accepts one new phone."); err != nil {
			return fail(err)
		}
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			var phone string
			err = store.read.QueryRowContext(ctx, "SELECT coalesce(phone_id,'') FROM setup_windows WHERE id=?", id).Scan(&phone)
			if err != nil {
				return fail(err)
			}
			if phone != "" {
				_, fingerprint, _, err := store.phone(ctx, phone)
				if err != nil {
					return fail(err)
				}
				name := caFileName(fingerprint)
				_, err = fmt.Fprintf(stdout, "Registered phone: %s\nCA fingerprint: %s\nCA public key: %s\nCompare the fingerprint with the phone and confirm registration. Install the public key on intended hosts and configure host-qualified principals. The first phone on a fresh database is the durable default; additional phones require an explicit host caFingerprint and broker restart.\n", phone, fingerprint, filepath.Join(config.StateDir, "phone-ca", name))
				if err != nil {
					return fail(err)
				}
				return 0
			}
			if time.Now().After(deadline) {
				return fail(errors.New("pairing window expired"))
			}
			select {
			case <-ctx.Done():
				return fail(ctx.Err())
			case <-ticker.C:
			}
		}
	default:
		return fail(errors.New("unknown command"))
	}
}
