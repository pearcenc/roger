package broker

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"golang.org/x/crypto/ssh"
)

// INT-011/012/031: local administration against a running broker's database.
func TestPhoneAdministration(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	pending := b.request(t, "a")
	issued := b.request(t, "b")
	for _, request := range []api.CertificateRequest{pending, issued} {
		requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, request)), 201)
	}
	certificate := b.certificate(t, issued, 42)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+issued.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &certificate})), 200)
	configPath := filepath.Join(filepath.Dir(b.config.StateDir), "broker.json")
	if err := os.WriteFile(configPath, encoded(t, b.config), 0600); err != nil {
		t.Fatal(err)
	}
	id := ssh.FingerprintSHA256(b.phone.signer.PublicKey())
	var out, diagnostic bytes.Buffer
	run := func(args ...string) int {
		t.Helper()
		out.Reset()
		diagnostic.Reset()
		return Run(t.Context(), args, &out, &diagnostic)
	}
	if code := run("phone", "list", "--config", configPath); code != 0 || out.Len() != 0 || !strings.Contains(diagnostic.String(), id) || !strings.Contains(diagnostic.String(), "Revoked: false") || !strings.Contains(diagnostic.String(), "Default route: true") || !strings.Contains(diagnostic.String(), caFileName(ssh.FingerprintSHA256(b.ca.signer.PublicKey()))) {
		t.Fatalf("list: %d %s %s", code, &out, &diagnostic)
	}
	if code := run("phone", "revoke", id, "--config", configPath); code != 0 {
		t.Fatal(code, &diagnostic)
	}
	events := auditEvents(t, out.String(), "phone.revoked")
	if len(events) != 1 || events[0]["approverFingerprint"] != id || events[0]["caFingerprint"] != ssh.FingerprintSHA256(b.ca.signer.PublicKey()) {
		t.Fatal(events)
	}
	if expired := auditEvents(t, out.String(), "request.expired"); len(expired) != 1 || expired[0]["requestId"] != pending.RequestID {
		t.Fatal(expired)
	}
	stored, err := b.store.getRequest(t.Context(), pending.RequestID)
	if err != nil || stored.State != "expired" || !stored.Decided.Valid {
		t.Fatal(stored, err)
	}
	stored, err = b.store.getRequest(t.Context(), issued.RequestID)
	if err != nil || stored.State != "issued" || stored.Certificate.String != certificate {
		t.Fatal(stored, err)
	}
	requireCode(t, b.call(t, b.phone, "GET", "/v1/phones/me", nil), 401)
	denialCode := "user_denied"
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+pending.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: &denialCode})), 401)
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, b.request(t, "c"))), 403)
	requireCode(t, b.call(t, b.requester, "GET", "/v1/requests/"+pending.RequestID, nil), 200)
	// An exact registration replay must never restore revoked authority.
	b.register(t)
	requireCode(t, b.call(t, b.phone, "GET", "/v1/phones/me", nil), 401)
	if code := run("phone", "revoke", "--config", configPath, id); code != 0 || out.Len() != 0 {
		t.Fatalf("repeat: %d %s %s", code, &out, &diagnostic)
	}
	if code := run("phone", "list", "--config", configPath); code != 0 || out.Len() != 0 || !strings.Contains(diagnostic.String(), "Revoked: true") {
		t.Fatal(code, &out, &diagnostic)
	}
	// Opening a separate connection preserves the state for a future process.
	reopened, err := Open(t.Context(), b.config.StateDir, b.config.BrokerID)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, _, _, err = reopened.phone(t.Context(), id); err != sql.ErrNoRows {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"phone"}, {"phone", "unknown"}, {"phone", "revoke", ""},
		{"phone", "revoke", "invalid", "--config", configPath},
		{"phone", "revoke", ssh.FingerprintSHA256(makeKey(t, true).signer.PublicKey()), "--config", configPath},
		{"phone", "list", "--config", configPath, "extra"},
	} {
		if code := run(args...); code == 0 || out.Len() != 0 {
			t.Fatal(args, code, &out, &diagnostic)
		}
	}
}

func TestRevocationRollsBackWithPendingCleanup(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	request := b.request(t, "d")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, request)), 201)
	// A storage failure during cleanup must leave the phone active and its work pending.
	if _, err := b.store.write.ExecContext(t.Context(), `CREATE TRIGGER refuse_expiry BEFORE UPDATE OF state ON requests BEGIN SELECT RAISE(ABORT, 'test storage failure'); END`); err != nil {
		t.Fatal(err)
	}
	id := ssh.FingerprintSHA256(b.phone.signer.PublicKey())
	if _, _, err := b.store.revokePhone(t.Context(), id, b.clock.Load()); err == nil {
		t.Fatal("revocation unexpectedly succeeded")
	}
	requireCode(t, b.call(t, b.phone, "GET", "/v1/phones/me", nil), 200)
	stored, err := b.store.getRequest(t.Context(), request.RequestID)
	if err != nil || stored.State != "pending" {
		t.Fatal(stored, err)
	}
}
