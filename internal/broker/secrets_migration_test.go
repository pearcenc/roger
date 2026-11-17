package broker

import (
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"golang.org/x/crypto/ssh"
)

func TestSecretStateMigrationPreservesCertificateAndRouting(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	r := b.request(t, "a")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
	certificate := b.certificate(t, r, 42)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &certificate})), 200)
	before, err := b.store.getRequest(t.Context(), r.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	// Restore the real v4 table shapes and constraints, retaining rows. Merely
	// changing user_version would not exercise the legacy state constraint.
	_, err = b.store.write.ExecContext(t.Context(), `CREATE TEMP TABLE saved_requests AS SELECT * FROM requests;
CREATE TEMP TABLE saved_artifacts AS SELECT request_id,certificate,ca_fingerprint,serial FROM artifacts;
DROP TABLE artifacts;
DROP TABLE requests;
CREATE TABLE requests (id TEXT PRIMARY KEY, requester_id TEXT NOT NULL, host_id TEXT NOT NULL,
phone_id TEXT NOT NULL REFERENCES phones(id), body BLOB NOT NULL,
state TEXT NOT NULL CHECK(state IN ('pending','issued','denied','expired')),
created INTEGER NOT NULL, expires INTEGER NOT NULL, decided INTEGER, decision BLOB);
INSERT INTO requests SELECT * FROM saved_requests;
CREATE INDEX pending_phone ON requests(phone_id,state,created);
CREATE INDEX pending_requester ON requests(requester_id,state);
CREATE TABLE artifacts (request_id TEXT PRIMARY KEY REFERENCES requests(id),certificate TEXT NOT NULL,ca_fingerprint TEXT NOT NULL,serial TEXT NOT NULL);
INSERT INTO artifacts SELECT * FROM saved_artifacts;
DROP TABLE saved_requests;
DROP TABLE saved_artifacts;
DROP TABLE aws_profile_proposals; DROP TABLE metadata_catalogs;
PRAGMA user_version=4;`)
	if err != nil {
		t.Fatal(err)
	}
	restartBroker(t, b)
	assertBootstrap(t, b, true, ssh.FingerprintSHA256(b.phone.signer.PublicKey()))
	after, err := b.store.getRequest(t.Context(), r.RequestID)
	if err != nil || after.Certificate != before.Certificate || after.Serial != before.Serial || string(after.Body) != string(before.Body) || string(after.Decision) != string(before.Decision) || after.State != "issued" {
		t.Fatal("migration changed existing certificate", err)
	}
	requireCode(t, b.call(t, b.requester, "GET", "/v1/requests/"+r.RequestID, nil), 200)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &certificate})), 200)
	var violations int
	rows, err := b.store.read.QueryContext(t.Context(), "PRAGMA foreign_key_check")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		violations++
	}
	err = rows.Err()
	rows.Close()
	if err != nil || violations != 0 {
		t.Fatal("migration foreign keys", violations, err)
	}
	// Migration opens the new state without reopening initial registration.
	if _, err := b.store.write.ExecContext(t.Context(), "UPDATE requests SET state='released' WHERE id=?", r.RequestID); err != nil {
		t.Fatal("released state unavailable", err)
	}
}
