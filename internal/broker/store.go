package broker

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

//go:embed migrations/007_aws_proposals.sql
var awsProposalMigration string

// Store serializes writes and uses a separate read pool. SQLite owns cross-process exclusion.
type Store struct {
	write *sql.DB
	read  *sql.DB
}

func Open(ctx context.Context, directory, brokerID string) (*Store, error) {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	if err := private(directory, true); err != nil {
		return nil, err
	}
	path := filepath.Join(directory, "roger.db")
	if _, err := os.Stat(path); err == nil {
		if err = private(path, false); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	for _, auxiliary := range []string{path + "-wal", path + "-shm"} {
		if _, err := os.Lstat(auxiliary); err == nil {
			if err = private(auxiliary, false); err != nil {
				return nil, err
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	// Create the file privately before SQLite can open it, independently of caller umask.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	dsn := (&url.URL{Scheme: "file", Path: path}).String() + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_txlock=immediate"
	writer, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	writer.SetMaxOpenConns(1)
	s := &Store{write: writer}
	ok := false
	defer func() {
		if !ok {
			_ = writer.Close()
		}
	}()
	var existingVersion int
	if err = writer.QueryRowContext(ctx, "PRAGMA user_version").Scan(&existingVersion); err != nil {
		return nil, err
	}
	if existingVersion != 0 && existingVersion != 8 {
		return nil, errors.New("incompatible database schema; start with an empty state directory")
	}
	if _, err = writer.ExecContext(ctx, "PRAGMA journal_mode=WAL"); err != nil {
		return nil, err
	}
	tx, err := writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return nil, err
	}
	if version != 0 && version != 8 {
		return nil, errors.New("incompatible database schema; start with an empty state directory")
	}
	if version == 0 {
		_, err = tx.ExecContext(ctx, `CREATE TABLE meta (broker_id TEXT NOT NULL);
   CREATE TABLE phones (id TEXT PRIMARY KEY, transport_key BLOB NOT NULL, ca_fingerprint TEXT NOT NULL UNIQUE, ca_key BLOB NOT NULL, registration BLOB NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
   CREATE TABLE requests (id TEXT PRIMARY KEY, requester_id TEXT NOT NULL, host_id TEXT NOT NULL, phone_id TEXT NOT NULL REFERENCES phones(id), body BLOB NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','issued','denied','expired')), created INTEGER NOT NULL, expires INTEGER NOT NULL, decided INTEGER, decision BLOB);
   CREATE INDEX pending_phone ON requests(phone_id,state,created);
   CREATE INDEX pending_requester ON requests(requester_id,state);
   CREATE TABLE artifacts (request_id TEXT PRIMARY KEY REFERENCES requests(id), certificate TEXT NOT NULL, ca_fingerprint TEXT NOT NULL, serial TEXT NOT NULL);
   PRAGMA user_version=1;`)
		if err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO meta(broker_id) VALUES (?)", brokerID); err != nil {
			return nil, err
		}
	}
	if version < 2 {
		_, err = tx.ExecContext(ctx, `CREATE TABLE requester_enrollments (
          id TEXT PRIMARY KEY, label TEXT NOT NULL, public_key TEXT NOT NULL,
          fingerprint TEXT NOT NULL UNIQUE,
          body BLOB NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','approved','denied')),
          decision BLOB, expires INTEGER NOT NULL);
          CREATE INDEX enrollment_pending ON requester_enrollments(state,expires);
          PRAGMA user_version=2;`)
		if err != nil {
			return nil, err
		}
	}
	if version < 3 {
		// Only a newly created database may bootstrap automatically. Legacy
		// installations stay closed even if their phones have been deleted.
		_, err = tx.ExecContext(ctx, `ALTER TABLE meta ADD COLUMN bootstrap_closed INTEGER NOT NULL DEFAULT 1 CHECK(bootstrap_closed IN (0,1));
          ALTER TABLE meta ADD COLUMN default_phone_id TEXT;
          PRAGMA user_version=3;`)
		if err != nil {
			return nil, err
		}
		if version == 0 {
			if _, err = tx.ExecContext(ctx, "UPDATE meta SET bootstrap_closed=0"); err != nil {
				return nil, err
			}
		}
	}
	if version < 4 {
		_, err = tx.ExecContext(ctx, `CREATE TABLE push_tokens (
   phone_id TEXT PRIMARY KEY REFERENCES phones(id), token TEXT NOT NULL,
   environment TEXT NOT NULL, topic TEXT NOT NULL, valid INTEGER NOT NULL DEFAULT 1,
   generation INTEGER NOT NULL DEFAULT 1, next_push_at INTEGER NOT NULL DEFAULT 0);
   PRAGMA user_version=4;`)
		if err != nil {
			return nil, err
		}
	}
	if version < 5 {
		// Rebuild the checked state column while preserving existing artifacts
		// and all phone/routing identities. Foreign keys stay enabled throughout.
		_, err = tx.ExecContext(ctx, `CREATE TABLE requests_v5 (
   id TEXT PRIMARY KEY, requester_id TEXT NOT NULL, host_id TEXT NOT NULL,
   phone_id TEXT NOT NULL REFERENCES phones(id), body BLOB NOT NULL,
   state TEXT NOT NULL CHECK(state IN ('pending','issued','released','denied','expired')),
   created INTEGER NOT NULL, expires INTEGER NOT NULL, decided INTEGER, decision BLOB);
   INSERT INTO requests_v5 SELECT * FROM requests;
   CREATE TEMP TABLE saved_artifacts AS SELECT * FROM artifacts;
   DROP TABLE artifacts;
   DROP TABLE requests;
   ALTER TABLE requests_v5 RENAME TO requests;
   CREATE INDEX pending_phone ON requests(phone_id,state,created);
   CREATE INDEX pending_requester ON requests(requester_id,state);
   CREATE TABLE artifacts (request_id TEXT PRIMARY KEY REFERENCES requests(id),
   certificate TEXT NOT NULL DEFAULT '', ca_fingerprint TEXT NOT NULL DEFAULT '',
   serial TEXT NOT NULL DEFAULT '', sealed BLOB, sealed_digest TEXT NOT NULL DEFAULT '');
   INSERT INTO artifacts(request_id,certificate,ca_fingerprint,serial)
   SELECT request_id,certificate,ca_fingerprint,serial FROM saved_artifacts;
   DROP TABLE saved_artifacts;
   PRAGMA user_version=5;`)
		if err != nil {
			return nil, err
		}
	}
	if version < 7 {
		if _, err = tx.ExecContext(ctx, awsProposalMigration); err != nil {
			return nil, err
		}
	}
	if version < 8 {
		if _, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS revoked_requesters (
			fingerprint TEXT PRIMARY KEY
		); PRAGMA user_version=8;`); err != nil {
			return nil, err
		}
	}
	var savedID string
	if err = tx.QueryRowContext(ctx, "SELECT broker_id FROM meta").Scan(&savedID); err != nil {
		return nil, err
	}
	if savedID != brokerID {
		return nil, errors.New("database belongs to another brokerId")
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	reader, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path}).String()+"?mode=ro&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	reader.SetMaxOpenConns(4)
	s.read = reader
	ok = true
	return s, nil
}
func (s *Store) Close() error { return errors.Join(s.read.Close(), s.write.Close()) }
func (s *Store) transaction(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type storedRequest struct {
	ID, RequesterID, HostID, PhoneID, State string
	Body, Decision                          []byte
	Created, Expires                        uint64
	Decided                                 sql.NullInt64
	Certificate, CAFingerprint, Serial      sql.NullString
	Sealed                                  []byte
	SealedDigest                            sql.NullString
}

func scanRequest(row interface{ Scan(...any) error }) (storedRequest, error) {
	var r storedRequest
	err := row.Scan(&r.ID, &r.RequesterID, &r.HostID, &r.PhoneID, &r.Body, &r.State, &r.Created, &r.Expires, &r.Decided, &r.Decision, &r.Certificate, &r.CAFingerprint, &r.Serial, &r.Sealed, &r.SealedDigest)
	return r, err
}

const requestQuery = `SELECT r.id,r.requester_id,r.host_id,r.phone_id,r.body,r.state,r.created,r.expires,r.decided,r.decision,a.certificate,a.ca_fingerprint,a.serial,a.sealed,a.sealed_digest FROM requests r LEFT JOIN artifacts a ON a.request_id=r.id WHERE r.id=?`

func (s *Store) getRequest(ctx context.Context, id string) (storedRequest, error) {
	return scanRequest(s.read.QueryRowContext(ctx, requestQuery, id))
}
func (s *Store) expireRequests(ctx context.Context, now uint64) ([]auditFields, error) {
	var expired []auditFields
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE artifacts SET sealed=NULL WHERE sealed IS NOT NULL AND request_id IN (SELECT id FROM requests WHERE expires<=?)", now); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "UPDATE requests SET state='expired',decided=? WHERE id IN (SELECT id FROM requests WHERE state='pending' AND expires<=? LIMIT 100) AND state='pending' RETURNING id,requester_id,host_id,phone_id", now, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f auditFields
			if err := rows.Scan(&f.RequestID, &f.RequesterID, &f.HostID, &f.ApproverFingerprint); err != nil {
				return err
			}
			expired = append(expired, f)
		}
		return rows.Err()
	})
	return expired, err
}
func (s *Server) expire(ctx context.Context, now uint64) error {
	for {
		expired, err := s.store.expireRequests(ctx, now)
		if err != nil {
			return err
		}
		for _, f := range expired {
			s.notify(f.RequestID)
			s.audit(ctx, "request.expired", "expired", f)
		}
		if len(expired) < 100 {
			return nil
		}
	}
}
func (s *Store) phone(ctx context.Context, id string) ([]byte, string, []byte, error) {
	var transport, ca []byte
	var fingerprint string
	err := s.read.QueryRowContext(ctx, "SELECT transport_key,ca_fingerprint,ca_key FROM phones WHERE id=? AND revoked=0", id).Scan(&transport, &fingerprint, &ca)
	return transport, fingerprint, ca, err
}
func (s *Store) saveCA(directory, fingerprint, text string) error {
	name := caFileName(fingerprint)
	path := filepath.Join(directory, "phone-ca")
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	if err := private(path, true); err != nil {
		return err
	}
	target := filepath.Join(path, name)
	if old, err := os.ReadFile(target); err == nil {
		if string(old) != text {
			return errors.New("saved CA public key differs")
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(path, ".ca-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(text); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	fileFault("ca-before-link")
	if err = os.Link(f.Name(), target); err != nil {
		if errors.Is(err, os.ErrExist) {
			existing, readErr := os.ReadFile(target)
			if readErr == nil && string(existing) == text {
				return nil
			}
		}
		return fmt.Errorf("save CA public key: %w", err)
	}
	fileFault("ca-after-link")
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func caFileName(fingerprint string) string {
	return "SHA256_" + strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimPrefix(fingerprint, "SHA256:")) + ".pub"
}
