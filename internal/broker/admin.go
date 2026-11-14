package broker

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"
)

type phoneSummary struct {
	expired           []auditFields
	ID, CAFingerprint string
	Revoked           bool
	Default           bool
}

func (s *Store) listPhones(ctx context.Context) ([]phoneSummary, error) {
	rows, err := s.read.QueryContext(ctx, "SELECT id,ca_fingerprint,revoked,coalesce(id=(SELECT default_phone_id FROM meta),0) FROM phones ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var phones []phoneSummary
	for rows.Next() {
		var phone phoneSummary
		if err = rows.Scan(&phone.ID, &phone.CAFingerprint, &phone.Revoked, &phone.Default); err != nil {
			return nil, err
		}
		phones = append(phones, phone)
	}
	return phones, rows.Err()
}

// revokePhone serializes revocation with result acceptance and request creation.
// Issued certificates remain valid; revocation only prevents further broker work.
func (s *Store) revokePhone(ctx context.Context, id string, now uint64) (phoneSummary, bool, error) {
	phone := phoneSummary{ID: id}
	changed := false
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, "SELECT ca_fingerprint,revoked FROM phones WHERE id=?", id).Scan(&phone.CAFingerprint, &phone.Revoked); err != nil {
			return err
		}
		if phone.Revoked {
			return nil
		}
		result, err := tx.ExecContext(ctx, "UPDATE phones SET revoked=1 WHERE id=? AND revoked=0", id)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return errConflict
		}
		rows, err := tx.QueryContext(ctx, "UPDATE requests SET state='expired',decided=? WHERE phone_id=? AND state='pending' RETURNING id,requester_id,host_id,phone_id", now, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f auditFields
			if err := rows.Scan(&f.RequestID, &f.RequesterID, &f.HostID, &f.ApproverFingerprint); err != nil {
				return err
			}
			phone.expired = append(phone.expired, f)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		changed = true
		phone.Revoked = true
		return nil
	})
	return phone, changed, err
}

func runPhone(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fail := func(err error) int { _, _ = fmt.Fprintln(stderr, "roger-broker:", err); return 1 }
	if len(args) == 0 || (args[0] != "list" && args[0] != "revoke") {
		return fail(errors.New("use phone list or phone revoke PHONE --config FILE"))
	}
	command := args[0]
	args = args[1:]
	// Accept both documented PHONE --config FILE and Go's flags-first form.
	var id string
	if command == "revoke" && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	flags := flag.NewFlagSet("phone "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "private broker config")
	if err := flags.Parse(args); err != nil {
		return 1
	}
	if command == "revoke" && id == "" && flags.NArg() == 1 {
		id = flags.Arg(0)
	} else if flags.NArg() != 0 {
		return fail(errors.New("unexpected arguments"))
	}
	if *configPath == "" {
		return fail(errors.New("--config is required"))
	}
	if command == "revoke" && !authFingerprint(id) {
		return fail(errors.New("PHONE must be the transport key SHA256 fingerprint from phone list"))
	}
	config, err := LoadConfig(*configPath)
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
	if command == "list" {
		phones, err := store.listPhones(ctx)
		if err != nil {
			return fail(err)
		}
		for _, phone := range phones {
			if _, err = fmt.Fprintf(stderr, "Phone: %s\nCA fingerprint: %s\nRevoked: %t\nDefault route: %t\nCA public key: %s\nCompare the fingerprint with the phone and confirm registration. Install this key on intended hosts and configure host-qualified principals. Explicit host caFingerprint values override the default route.\n\n", phone.ID, phone.CAFingerprint, phone.Revoked, phone.Default, filepath.Join(config.StateDir, "phone-ca", caFileName(phone.CAFingerprint))); err != nil {
				return fail(err)
			}
		}
		return 0
	}
	server, err := newServer(config, Registry{}, store, stdout, stderr)
	if err != nil {
		return fail(err)
	}
	defer server.closeOutput()
	phone, changed, err := store.revokePhone(ctx, id, uint64(time.Now().Unix()))
	if errors.Is(err, sql.ErrNoRows) {
		return fail(errors.New("phone not found"))
	}
	if err != nil {
		return fail(err)
	}
	if changed {
		for _, f := range phone.expired {
			server.audit(ctx, "request.expired", "expired", f)
		}
		server.audit(ctx, "phone.revoked", "revoked", auditFields{ApproverFingerprint: phone.ID, CAFingerprint: phone.CAFingerprint})
	}
	_, err = fmt.Fprintf(stderr, "Phone revoked: %s\nPending requests expired. Already issued certificates remain valid until expiry; use host revocation to invalidate them.\n", id)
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
