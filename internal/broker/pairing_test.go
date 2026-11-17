package broker

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"golang.org/x/crypto/ssh"
)

func registration(t *testing.T, phone, ca testKey) []byte {
	t.Helper()
	return encoded(t, api.Registration{V: 1, DeviceLabel: "Simulated phone", TransportKey: string(ssh.MarshalAuthorizedKey(phone.signer.PublicKey())), CAKey: string(ssh.MarshalAuthorizedKey(ca.signer.PublicKey()))})
}
func clearWindows(t *testing.T, b *testBroker) {
	t.Helper()
	if _, err := b.store.write.ExecContext(t.Context(), "DELETE FROM setup_windows"); err != nil {
		t.Fatal(err)
	}
}
func restartBroker(t *testing.T, b *testBroker) {
	t.Helper()
	if err := b.store.Close(); err != nil {
		t.Fatal(err)
	}
	var err error
	b.store, err = Open(t.Context(), b.config.StateDir, b.config.BrokerID)
	if err != nil {
		t.Fatal(err)
	}
	b.server.store = b.store
}
func assertBootstrap(t *testing.T, b *testBroker, closed bool, phone string) {
	t.Helper()
	var gotClosed bool
	var gotPhone string
	if err := b.store.read.QueryRowContext(t.Context(), "SELECT bootstrap_closed,coalesce(default_phone_id,'') FROM meta").Scan(&gotClosed, &gotPhone); err != nil {
		t.Fatal(err)
	}
	if gotClosed != closed || gotPhone != phone {
		t.Fatalf("bootstrap=(%t,%q), want (%t,%q)", gotClosed, gotPhone, closed, phone)
	}
}

func TestAutomaticPairingLifecycle(t *testing.T) {
	b := setupBroker(t)
	clearWindows(t, b)
	restartBroker(t, b) // A fresh service remains open without a timeout.
	b.clock.Store(5000)
	assertBootstrap(t, b, false, "")
	body := registration(t, b.phone, b.ca)
	// An invalid or unauthenticated proposal must not consume bootstrap.
	requireCode(t, b.call(t, b.requester, "POST", "/v1/phones", body), 401)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/phones", registration(t, b.phone, b.phone)), 400)
	assertBootstrap(t, b, false, "")
	// Failed database writes roll back both registration and bootstrap state.
	if _, err := b.store.write.ExecContext(t.Context(), `CREATE TRIGGER reject_phone BEFORE UPDATE OF bootstrap_closed ON meta BEGIN SELECT RAISE(ABORT,'simulated disk failure'); END`); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, b.phone, "POST", "/v1/phones", body), 500)
	assertBootstrap(t, b, false, "")
	var count int
	if err := b.store.read.QueryRowContext(t.Context(), "SELECT count(*) FROM phones").Scan(&count); err != nil || count != 0 {
		t.Fatal("registration did not roll back", count, err)
	}
	if _, err := b.store.write.ExecContext(t.Context(), "DROP TRIGGER reject_phone"); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, b.phone, "POST", "/v1/phones", body), 200)
	id := ssh.FingerprintSHA256(b.phone.signer.PublicKey())
	assertBootstrap(t, b, true, id)
	restartBroker(t, b)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/phones", body), 200)
	other, ca := makeKey(t, true), makeKey(t, true)
	requireCode(t, b.call(t, other, "POST", "/v1/phones", registration(t, other, ca)), 403)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/phones", registration(t, b.phone, ca)), 409)
	requireCode(t, b.call(t, other, "POST", "/v1/phones", registration(t, other, b.ca)), 409)
	saved, err := os.ReadFile(filepath.Join(b.config.StateDir, "phone-ca", caFileName(ssh.FingerprintSHA256(b.ca.signer.PublicKey()))))
	if err != nil || string(saved) != string(ssh.MarshalAuthorizedKey(b.ca.signer.PublicKey())) {
		t.Fatal("CA export differs", err)
	}
	if _, _, err = b.store.revokePhone(t.Context(), id, b.clock.Load()); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, b.phone, "POST", "/v1/phones", body), 200)
	requireCode(t, b.call(t, b.phone, "GET", "/v1/phones/me", nil), 401)
	restartBroker(t, b)
	requireCode(t, b.call(t, other, "POST", "/v1/phones", registration(t, other, ca)), 403)
	// Even deleting the last phone must not reopen bootstrap or erase the default.
	if _, err = b.store.write.ExecContext(t.Context(), "DELETE FROM phones"); err != nil {
		t.Fatal(err)
	}
	restartBroker(t, b)
	assertBootstrap(t, b, true, id)
	requireCode(t, b.call(t, other, "POST", "/v1/phones", registration(t, other, ca)), 403)
}

func TestConcurrentPairingAcrossStores(t *testing.T) {
	b := setupBroker(t)
	clearWindows(t, b)
	second, err := Open(t.Context(), b.config.StateDir, b.config.BrokerID)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	otherServer, err := New(b.config, b.server.registry, second, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	otherServer.now = b.clock.Load
	// Both servers share the discard logger, avoiding test-buffer races.
	b.server.auditLogger = otherServer.auditLogger
	servers := []*testBroker{b, {server: otherServer, store: second, config: b.config}}
	servers[1].clock.Store(b.clock.Load())
	phones, cas := make([]testKey, 12), make([]testKey, 12)
	bodies := make([][]byte, 12)
	for i := range phones {
		phones[i] = makeKey(t, true)
		cas[i] = makeKey(t, true)
		bodies[i] = registration(t, phones[i], cas[i])
	}
	run := func() int {
		codes := make([]int, len(phones))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range phones {
			wg.Go(func() { <-start; codes[i] = servers[i%2].call(t, phones[i], "POST", "/v1/phones", bodies[i]).Code })
		}
		close(start)
		wg.Wait()
		winner := -1
		for i, code := range codes {
			if code == 200 {
				if winner != -1 {
					t.Fatal("multiple registrations accepted")
				}
				winner = i
			} else if code != 403 {
				t.Fatalf("registration %d: %d", i, code)
			}
		}
		if winner < 0 {
			t.Fatal("no registration accepted")
		}
		return winner
	}
	winner := run()
	id := ssh.FingerprintSHA256(phones[winner].signer.PublicKey())
	assertBootstrap(t, b, true, id)
	// Remove the winner from this batch and explicitly allow exactly one more.
	phones[winner] = makeKey(t, true)
	cas[winner] = makeKey(t, true)
	bodies[winner] = registration(t, phones[winner], cas[winner])
	if _, err = b.store.write.ExecContext(t.Context(), "INSERT INTO setup_windows(id,expires) VALUES ('additional',1300)"); err != nil {
		t.Fatal(err)
	}
	run()
	assertBootstrap(t, b, true, id)
	var count int
	if err = b.store.read.QueryRowContext(t.Context(), "SELECT count(*) FROM phones").Scan(&count); err != nil || count != 2 {
		t.Fatal(count, err)
	}
}

func TestLegacyPairingMigrationStaysClosed(t *testing.T) {
	for _, version := range []int{1, 2} {
		for _, state := range []string{"empty", "one", "revoked", "multiple"} {
			t.Run(fmt.Sprintf("v%d/%s", version, state), func(t *testing.T) {
				b := setupBroker(t)
				if state != "empty" {
					requireCode(t, b.call(t, b.phone, "POST", "/v1/phones", registration(t, b.phone, b.ca)), 200)
					if state == "multiple" {
						other, ca := makeKey(t, true), makeKey(t, true)
						if _, err := b.store.write.ExecContext(t.Context(), "INSERT INTO setup_windows(id,expires) VALUES ('more',1300)"); err != nil {
							t.Fatal(err)
						}
						requireCode(t, b.call(t, other, "POST", "/v1/phones", registration(t, other, ca)), 200)
					}
					if state == "revoked" {
						if _, err := b.store.write.ExecContext(t.Context(), "UPDATE phones SET revoked=1"); err != nil {
							t.Fatal(err)
						}
					}
				}
				clearWindows(t, b)
				// Restore the exact pre-default-routing meta schema; leave all other legacy tables intact.
				sql := `DROP TABLE aws_profile_proposals; DROP TABLE metadata_catalogs; DROP TABLE push_tokens; ALTER TABLE meta RENAME TO new_meta; CREATE TABLE meta (broker_id TEXT NOT NULL); INSERT INTO meta SELECT broker_id FROM new_meta; DROP TABLE new_meta;`
				if version == 1 {
					sql += `DROP TABLE requester_enrollments;`
				}
				sql += fmt.Sprintf("PRAGMA user_version=%d;", version)
				if _, err := b.store.write.ExecContext(t.Context(), sql); err != nil {
					t.Fatal(err)
				}
				restartBroker(t, b)
				assertBootstrap(t, b, true, "")
				other, ca := makeKey(t, true), makeKey(t, true)
				requireCode(t, b.call(t, other, "POST", "/v1/phones", registration(t, other, ca)), 403)
				if _, err := b.store.write.ExecContext(t.Context(), "INSERT INTO setup_windows(id,expires) VALUES ('replacement',1300)"); err != nil {
					t.Fatal(err)
				}
				requireCode(t, b.call(t, other, "POST", "/v1/phones", registration(t, other, ca)), 200)
				restartBroker(t, b)
				assertBootstrap(t, b, true, "")
			})
		}
	}
}

func TestDefaultRoutingFailsClosed(t *testing.T) {
	b := setupBroker(t)
	clearWindows(t, b)
	h := b.server.registry.Hosts["test-host"]
	h.CAFingerprint = ""
	b.server.registry.Hosts[h.ID] = h
	b.register(t)
	r := b.request(t, "a")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
	other, ca := makeKey(t, true), makeKey(t, true)
	if _, err := b.store.write.ExecContext(t.Context(), "INSERT INTO setup_windows(id,expires) VALUES ('second',1300)"); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, other, "POST", "/v1/phones", registration(t, other, ca)), 200)
	// A second phone cannot read or return work routed to the default.
	requireCode(t, b.call(t, other, "GET", "/v1/approvals/"+r.RequestID, nil), 404)
	cert := b.certificate(t, r, 1)
	decision := encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &cert})
	requireCode(t, b.call(t, other, "POST", "/v1/approvals/"+r.RequestID+"/result", decision), 404)
	// Explicitly routing to the second phone does not transfer the first
	// phone's requester grants or already-queued work.
	h.CAFingerprint = ssh.FingerprintSHA256(ca.signer.PublicKey())
	b.server.registry.Hosts[h.ID] = h
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, b.request(t, "c"))), 403)
	requireCode(t, b.call(t, other, "GET", "/v1/approvals/"+r.RequestID, nil), 404)
	agent := makeKey(t, false)
	proposal := api.RequesterRegistration{V: 1, ID: "other-agent", Label: "Other agent", PublicKey: string(ssh.MarshalAuthorizedKey(agent.signer.PublicKey())), CAFingerprint: h.CAFingerprint}
	requireCode(t, b.call(t, agent, "POST", "/v1/requesters", encoded(t, proposal)), 200)
	grant := encoded(t, api.EnrollmentDecision{V: 1, Decision: "approved", Hosts: []string{h.ID}})
	requireCode(t, b.call(t, other, "POST", "/v1/enrollments/other-agent/result", grant), 200)
	request := b.request(t, "d")
	request.RequesterID = proposal.ID
	intent, err := intents.Certificate(request, b.config.AdvertisedOrigin)
	if err != nil {
		t.Fatal(err)
	}
	request.IntentSignature = agent.raw(t, intent.Message())
	requireCode(t, b.call(t, agent, "POST", "/v1/requests", encoded(t, request)), 201)
	requireCode(t, b.call(t, other, "GET", "/v1/approvals/"+request.RequestID, nil), 200)
	requireCode(t, b.call(t, b.phone, "GET", "/v1/approvals/"+request.RequestID, nil), 404)
	code := "user_denied"
	requireCode(t, b.call(t, other, "POST", "/v1/approvals/"+request.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: &code})), 200)
	// Unknown explicit routes override the default and fail closed.
	h.CAFingerprint = ssh.FingerprintSHA256(makeKey(t, true).signer.PublicKey())
	b.server.registry.Hosts[h.ID] = h
	requireCode(t, b.call(t, b.phone, "GET", "/v1/approvals/"+r.RequestID, nil), 404)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", decision), 404)
	h.CAFingerprint = ""
	b.server.registry.Hosts[h.ID] = h
	id := ssh.FingerprintSHA256(b.phone.signer.PublicKey())
	if _, _, err := b.store.revokePhone(t.Context(), id, b.clock.Load()); err != nil {
		t.Fatal(err)
	}
	restartBroker(t, b)
	stored, err := b.store.getRequest(t.Context(), r.RequestID)
	if err != nil || stored.State != "expired" {
		t.Fatal(stored.State, err)
	}
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, b.request(t, "b"))), 403)
	var hosts api.Hosts
	response := b.call(t, b.requester, "GET", "/v1/hosts", nil)
	requireCode(t, response, 200)
	if err = json.Unmarshal(response.Body.Bytes(), &hosts); err != nil || len(hosts.Hosts) != 0 {
		t.Fatal(hosts, err)
	}
	assertBootstrap(t, b, true, id)
}

func TestAutomaticPairingExportRecovery(t *testing.T) {
	b := setupBroker(t)
	clearWindows(t, b)
	path := filepath.Join(b.config.StateDir, "phone-ca")
	if err := os.WriteFile(path, []byte("blocked export"), 0600); err != nil {
		t.Fatal(err)
	}
	body := registration(t, b.phone, b.ca)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/phones", body), 500)
	id := ssh.FingerprintSHA256(b.phone.signer.PublicKey())
	assertBootstrap(t, b, true, id)
	restartBroker(t, b)
	other, ca := makeKey(t, true), makeKey(t, true)
	requireCode(t, b.call(t, other, "POST", "/v1/phones", registration(t, other, ca)), 403)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// Recover the export on an exact retry after restart without reopening pairing.
	requireCode(t, b.call(t, b.phone, "POST", "/v1/phones", body), 200)
	saved, err := os.ReadFile(filepath.Join(path, caFileName(ssh.FingerprintSHA256(b.ca.signer.PublicKey()))))
	if err != nil || string(saved) != string(ssh.MarshalAuthorizedKey(b.ca.signer.PublicKey())) {
		t.Fatal("CA export differs", err)
	}
	assertBootstrap(t, b, true, id)
}
