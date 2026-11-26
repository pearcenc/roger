package broker

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

func runPhoneList(ctx context.Context, configPath string, stderr io.Writer) int {
	fail := func(err error) int { _, _ = fmt.Fprintln(stderr, "roger-broker:", err); return 1 }
	config, err := LoadConfig(configPath)
	if err != nil {
		return fail(err)
	}
	if err = executableSafe(); err != nil {
		return fail(err)
	}
	store, err := Open(ctx, config.StateDir, config.BrokerID)
	if err != nil {
		return fail(err)
	}
	defer store.Close()
	var id, fingerprint string
	err = store.read.QueryRowContext(ctx, "SELECT id,ca_fingerprint FROM phones WHERE id=(SELECT default_phone_id FROM meta)").Scan(&id, &fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return 0
	}
	if err != nil {
		return fail(err)
	}
	_, err = fmt.Fprintf(stderr, "Phone: %s\nCA fingerprint: %s\nCA public key: %s\nCompare the fingerprint with the phone before installing the public key on SSH hosts.\n", id, fingerprint, filepath.Join(config.StateDir, "phone-ca", caFileName(fingerprint)))
	if err != nil {
		return fail(err)
	}
	return 0
}

func authFingerprint(value string) bool {
	if !strings.HasPrefix(value, "SHA256:") {
		return false
	}
	raw, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(value, "SHA256:"))
	return err == nil && len(raw) == 32
}
