package broker

import (
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"golang.org/x/crypto/ssh"
)

func registration(t *testing.T, phone, ca testKey) []byte {
	t.Helper()
	return encoded(t, api.Registration{V: 1, DeviceLabel: "Simulated phone", TransportKey: string(ssh.MarshalAuthorizedKey(phone.signer.PublicKey())), CAKey: string(ssh.MarshalAuthorizedKey(ca.signer.PublicKey()))})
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
	restartBroker(t, b) // A fresh service remains open without a timeout.
	b.clock.Store(5000)
	assertBootstrap(t, b, false, "")
	body := registration(t, b.phone, b.ca)
	// An invalid or unauthenticated proposal must not consume bootstrap.
	requireCode(t, b.call(t, b.requester, "POST", "/v2/phones", body), 401)
	requireCode(t, b.call(t, b.phone, "POST", "/v2/phones", registration(t, b.phone, b.phone)), 400)
	assertBootstrap(t, b, false, "")
	// Failed database writes roll back both registration and bootstrap state.
	if _, err := b.store.write.ExecContext(t.Context(), `CREATE TRIGGER reject_phone BEFORE UPDATE OF bootstrap_closed ON meta BEGIN SELECT RAISE(ABORT,'simulated disk failure'); END`); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, b.phone, "POST", "/v2/phones", body), 500)
	assertBootstrap(t, b, false, "")
	var count int
	if err := b.store.read.QueryRowContext(t.Context(), "SELECT count(*) FROM phones").Scan(&count); err != nil || count != 0 {
		t.Fatal("registration did not roll back", count, err)
	}
	if _, err := b.store.write.ExecContext(t.Context(), "DROP TRIGGER reject_phone"); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, b.phone, "POST", "/v2/phones", body), 200)
	id := ssh.FingerprintSHA256(b.phone.signer.PublicKey())
	assertBootstrap(t, b, true, id)
	restartBroker(t, b)
	requireCode(t, b.call(t, b.phone, "POST", "/v2/phones", body), 200)
	other, ca := makeKey(t, true), makeKey(t, true)
	requireCode(t, b.call(t, other, "POST", "/v2/phones", registration(t, other, ca)), 403)
	requireCode(t, b.call(t, b.phone, "POST", "/v2/phones", registration(t, b.phone, ca)), 409)
	requireCode(t, b.call(t, other, "POST", "/v2/phones", registration(t, other, b.ca)), 409)
	saved, err := os.ReadFile(filepath.Join(b.config.StateDir, "phone-ca", caFileName(ssh.FingerprintSHA256(b.ca.signer.PublicKey()))))
	if err != nil || string(saved) != string(ssh.MarshalAuthorizedKey(b.ca.signer.PublicKey())) {
		t.Fatal("CA export differs", err)
	}
	restartBroker(t, b)
	requireCode(t, b.call(t, other, "POST", "/v2/phones", registration(t, other, ca)), 403)
	// Even deleting the last phone must not reopen bootstrap or erase the default.
	if _, err = b.store.write.ExecContext(t.Context(), "DELETE FROM phones"); err != nil {
		t.Fatal(err)
	}
	restartBroker(t, b)
	assertBootstrap(t, b, true, id)
	requireCode(t, b.call(t, other, "POST", "/v2/phones", registration(t, other, ca)), 403)
}

func TestConcurrentPairingAcrossStores(t *testing.T) {
	b := setupBroker(t)
	second, err := Open(t.Context(), b.config.StateDir, b.config.BrokerID)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	otherServer, err := New(b.config, second, io.Discard)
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
			wg.Go(func() { <-start; codes[i] = servers[i%2].call(t, phones[i], "POST", "/v2/phones", bodies[i]).Code })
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
	var count int
	if err = b.store.read.QueryRowContext(t.Context(), "SELECT count(*) FROM phones").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}

func TestFreshInstallationAfterPhoneLoss(t *testing.T) {
	old := setupBroker(t)
	old.register(t)
	pending := old.request(t, "a")
	requireCode(t, old.call(t, old.requester, "POST", "/v2/requests", encoded(t, pending)), 201)

	fresh := setupBroker(t)
	fresh.register(t)
	requireCode(t, fresh.call(t, old.phone, "GET", "/v2/phones/me", nil), 401)
	requireCode(t, fresh.call(t, old.requester, "GET", "/v2/requests/"+pending.RequestID, nil), 401)
	response := fresh.call(t, fresh.phone, "GET", "/v2/approvals", nil)
	requireCode(t, response, 200)
	var queue api.Approvals
	if err := api.Decode(response.Body.Bytes(), &queue); err != nil || len(queue.Approvals) != 0 {
		t.Fatal("fresh installation inherited pending work", err)
	}
}

func TestAutomaticPairingExportRecovery(t *testing.T) {
	b := setupBroker(t)
	path := filepath.Join(b.config.StateDir, "phone-ca")
	if err := os.WriteFile(path, []byte("blocked export"), 0600); err != nil {
		t.Fatal(err)
	}
	body := registration(t, b.phone, b.ca)
	requireCode(t, b.call(t, b.phone, "POST", "/v2/phones", body), 500)
	id := ssh.FingerprintSHA256(b.phone.signer.PublicKey())
	assertBootstrap(t, b, true, id)
	restartBroker(t, b)
	other, ca := makeKey(t, true), makeKey(t, true)
	requireCode(t, b.call(t, other, "POST", "/v2/phones", registration(t, other, ca)), 403)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// Recover the export on an exact retry after restart without reopening pairing.
	requireCode(t, b.call(t, b.phone, "POST", "/v2/phones", body), 200)
	saved, err := os.ReadFile(filepath.Join(path, caFileName(ssh.FingerprintSHA256(b.ca.signer.PublicKey()))))
	if err != nil || string(saved) != string(ssh.MarshalAuthorizedKey(b.ca.signer.PublicKey())) {
		t.Fatal("CA export differs", err)
	}
	assertBootstrap(t, b, true, id)
}
