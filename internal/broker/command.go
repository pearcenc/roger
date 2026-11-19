package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"
)

func runService(ctx context.Context, command, configPath string, window time.Duration, stdout, stderr io.Writer) int {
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
		var entropy [16]byte
		if _, err = rand.Read(entropy[:]); err != nil {
			return fail(err)
		}
		id := hex.EncodeToString(entropy[:])
		deadline := time.Now().Add(window)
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
