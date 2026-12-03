package broker

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"github.com/joshpearce/roger/internal/sealed"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

func secretBroker(t *testing.T) *testBroker {
	t.Helper()
	b := setupBroker(t)
	b.register(t)
	b.requester = makeKey(t, false)
	enrollment := api.RequesterRegistration{V: 1, ID: "secret-agent", Label: "Secret agent", PublicKey: string(ssh.MarshalAuthorizedKey(b.requester.signer.PublicKey()))}
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requesters", encoded(t, enrollment)), 200)
	requireCode(t, b.call(t, b.phone, "POST", "/v2/enrollments/secret-agent/result", encoded(t, api.EnrollmentDecision{V: 1, ExpiresAt: b.clock.Load() + enrollmentLifetime, Fingerprint: ssh.FingerprintSHA256(b.requester.signer.PublicKey()), Decision: "approved"})), 200)
	return b
}

func (b *testBroker) secret(t *testing.T, id string, item bool) (api.SecretRequest, *ecdh.PrivateKey) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := api.SecretRequest{V: 1, RequestID: strings.Repeat(id, 32), RequesterID: "secret-agent", CreatedAt: b.clock.Load(), ExpiresAt: b.clock.Load() + 300, Reason: "PRIVATE REASON", HostID: "test-vault", RecipientKey: key.PublicKey().Bytes()}
	if item {
		id, name := "SyntheticItem_1", "PRIVATE ITEM NAME"
		r.ItemID = &id
		r.ItemName = &name
	}
	b.signSecret(t, &r)
	return r, key
}

func (b *testBroker) signSecret(t *testing.T, r *api.SecretRequest) {
	t.Helper()
	r.Operation = r.ExpectedOperation()
	i, err := intents.Secret(*r, b.config.AdvertisedOrigin)
	if err != nil {
		t.Fatal(err)
	}
	r.IntentSignature = b.requester.raw(t, i.Message())
}

func wireSecret(r api.SecretRequest, audience string) wire.SecretIntentFields {
	return wire.SecretIntentFields{RequestID: r.RequestID, Audience: audience, RequesterID: r.RequesterID, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Reason: r.Reason, HostID: r.HostID, RecipientKey: r.RecipientKey, ItemID: r.ItemID, ItemName: r.ItemName}
}

func TestVaultDirectoryRejectsSubstitutionAndSchedulesPush(t *testing.T) {
	b := secretBroker(t)
	fake := &fakePush{}
	b.server.pushSender = fake
	requireCode(t, b.call(t, b.phone, "PUT", "/v2/phones/me/push-token", pushBody(t, "abcdef123456")), 200)
	r, _ := b.secret(t, "a", false)
	r.HostID = wire.VaultDirectory
	r.Operation = api.VaultDirectoryOperation
	submit := func() int {
		return b.call(t, b.requester, "POST", "/v2/requests", encoded(t, r)).Code
	}
	if submit() != 400 {
		t.Fatal("accepted substituted directory selector")
	}
	b.signSecret(t, &r)
	r.Operation = api.VaultListOperation
	if submit() != 400 {
		t.Fatal("accepted inconsistent directory operation")
	}
	if len(b.server.pushQueue) != 0 {
		t.Fatal("invalid directory scheduled a push")
	}
	r.Operation = api.VaultDirectoryOperation
	if submit() != 201 || len(b.server.pushQueue) != 1 {
		t.Fatal("new directory request did not schedule a push")
	}
	if submit() != 200 || len(b.server.pushQueue) != 1 {
		t.Fatal("retry should leave the original push queued once")
	}
	b.server.sendPush(t.Context(), <-b.server.pushQueue)
	if len(fake.calls) != 1 || fake.calls[0].RequestID != r.RequestID || fake.calls[0].Expires != r.ExpiresAt {
		t.Fatal("unexpected directory push")
	}
}

func TestSecretQueueDurabilityPrivacyAndExpiry(t *testing.T) {
	for _, operation := range []string{"list", "item", "directory", "implicit"} {
		t.Run(operation, func(t *testing.T) {
			item := operation == "item"
			b := secretBroker(t)
			r, key := b.secret(t, "a", item)
			switch operation {
			case "directory":
				r.HostID = wire.VaultDirectory
			case "implicit":
				r.HostID = wire.OnlyVault
			}
			b.signSecret(t, &r)
			body := encoded(t, r)
			requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", body), 201)
			requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", body), 200)
			review := b.call(t, b.phone, "GET", "/v2/approvals/"+r.RequestID, nil)
			requireCode(t, review, 200)
			var approval api.Approval
			if err := json.Unmarshal(review.Body.Bytes(), &approval); err != nil || !bytes.Equal(approval.Request, body) {
				t.Fatal("review changed signed body", err)
			}
			plain := []byte(`{"v":1,"items":[],"syntheticCanary":"ROGER-CANARY-secret-privacy-value"}`)
			cipher, err := sealed.Seal(plain, wireSecret(r, b.config.AdvertisedOrigin))
			if err != nil {
				t.Fatal(err)
			}
			result := base64.StdEncoding.EncodeToString(cipher)
			d := api.Decision{V: 1, Decision: "approved", SealedResult: &result}
			target := "/v2/approvals/" + r.RequestID + "/result"
			requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, d)), 200)
			restartBroker(t, b)
			requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, d)), 200)
			response := b.call(t, b.requester, "GET", "/v2/requests/"+r.RequestID, nil)
			requireCode(t, response, 200)
			retry := b.call(t, b.requester, "GET", "/v2/requests/"+r.RequestID, nil)
			requireCode(t, retry, 200)
			if !bytes.Equal(response.Body.Bytes(), retry.Body.Bytes()) {
				t.Fatal("retry after losing a GET response changed the released result")
			}
			var state api.State
			if err := json.Unmarshal(response.Body.Bytes(), &state); err != nil || state.State != "released" || state.SealedResult != result || state.Certificate != "" {
				t.Fatal("missing sealed artifact", err)
			}
			opened, err := sealed.Open(cipher, wireSecret(r, b.config.AdvertisedOrigin), key)
			if err != nil || !bytes.Equal(opened, plain) {
				t.Fatal("requester could not open", err)
			}
			changed := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 49))
			d.SealedResult = &changed
			requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, d)), 409)
			other := makeKey(t, false)
			requireCode(t, b.call(t, other, "GET", "/v2/requests/"+r.RequestID, nil), 401)
			stored, err := b.store.getRequest(t.Context(), r.RequestID)
			if err != nil || bytes.Contains(stored.Decision, []byte(result)) || stored.SealedDigest.String != digest(cipher) {
				t.Fatal("duplicate artifact or missing digest", err)
			}
			events := auditEvents(t, b.logs.String(), "secret.result.stored")
			if len(events) != 1 || events[0]["sealedResultDigest"] != digest(cipher) {
				t.Fatal("audit mismatch", events)
			}
			for _, canary := range []string{r.Reason, "PRIVATE ITEM NAME", result, base64.StdEncoding.EncodeToString(r.RecipientKey), string(plain)} {
				if strings.Contains(b.logs.String(), canary) {
					t.Fatal("private data in audit")
				}
			}
			canary := []byte("ROGER-CANARY-secret-privacy-value")
			hash := sha256.Sum256(canary)
			patterns := [][]byte{canary, []byte(base64.StdEncoding.EncodeToString(canary)), []byte(hex.EncodeToString(canary)), []byte(hex.EncodeToString(hash[:]))}
			for i := 0; i+8 <= len(canary); i++ {
				patterns = append(patterns, canary[i:i+8])
			}
			for _, name := range []string{"roger.db", "roger.db-wal"} {
				data, err := os.ReadFile(filepath.Join(b.config.StateDir, name))
				if os.IsNotExist(err) {
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, pattern := range patterns {
					if bytes.Contains(data, pattern) {
						t.Fatal("plaintext canary in broker storage")
					}
				}
			}
			b.clock.Store(r.ExpiresAt)
			response = b.call(t, b.requester, "GET", "/v2/requests/"+r.RequestID, nil)
			requireCode(t, response, 200)
			if err := json.Unmarshal(response.Body.Bytes(), &state); err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(response.Body.Bytes(), []byte("sealedResult")) {
				t.Fatal("expired ciphertext returned")
			}
			stored, err = b.store.getRequest(t.Context(), r.RequestID)
			if err != nil || len(stored.Sealed) != 0 || stored.SealedDigest.String != digest(cipher) || stored.State != "released" {
				t.Fatal("expiry did not retain only digest", err)
			}
			d.SealedResult = &result
			requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, d)), 200)
			restartBroker(t, b)
			stored, err = b.store.getRequest(t.Context(), r.RequestID)
			if err != nil || len(stored.Sealed) != 0 {
				t.Fatal("expired ciphertext returned after restart", err)
			}
		})
	}
}

func TestRevokedRequesterCannotRetrieveReleasedSecret(t *testing.T) {
	b := secretBroker(t)
	r, _ := b.secret(t, "a", false)
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, r)), 201)
	result := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 49))
	decision := api.Decision{V: 1, Decision: "approved", SealedResult: &result}
	requireCode(t, b.call(t, b.phone, "POST", "/v2/approvals/"+r.RequestID+"/result", encoded(t, decision)), 200)
	target := "/v2/requests/" + r.RequestID
	requireCode(t, b.call(t, b.requester, "GET", target, nil), 200)
	revocation := api.RequesterRevocation{V: 1, Fingerprint: ssh.FingerprintSHA256(b.requester.signer.PublicKey())}
	requireCode(t, b.call(t, b.phone, "POST", "/v2/enrollments/secret-agent/revoke", encoded(t, revocation)), 200)
	response := b.call(t, b.requester, "GET", target, nil)
	requireCode(t, response, 403)
	if bytes.Contains(response.Body.Bytes(), []byte(result)) {
		t.Fatal("revoked requester received sealed bytes")
	}
}

func TestSecretOwnerAndPhoneAuthorization(t *testing.T) {
	b := secretBroker(t)
	r, _ := b.secret(t, "a", false)
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, r)), 201)
	other := makeKey(t, false)
	e := api.RequesterRegistration{V: 1, ID: "other-owner", Label: "Other", PublicKey: string(ssh.MarshalAuthorizedKey(other.signer.PublicKey()))}
	requireCode(t, b.call(t, other, "POST", "/v2/requesters", encoded(t, e)), 200)
	requireCode(t, b.call(t, b.phone, "POST", "/v2/enrollments/other-owner/result", encoded(t, api.EnrollmentDecision{V: 1, ExpiresAt: b.clock.Load() + enrollmentLifetime, Fingerprint: ssh.FingerprintSHA256(other.signer.PublicKey()), Decision: "approved"})), 200)
	phone, ca := makeKey(t, true), makeKey(t, true)
	requireCode(t, b.call(t, phone, "POST", "/v2/phones", registration(t, phone, ca)), 403)
	value := base64.StdEncoding.EncodeToString(make([]byte, 49))
	decision := encoded(t, api.Decision{V: 1, Decision: "approved", SealedResult: &value})
	target := "/v2/approvals/" + r.RequestID + "/result"
	requireCode(t, b.call(t, phone, "POST", target, decision), 401)
	requireCode(t, b.call(t, b.requester, "POST", target, decision), 403)
	requireCode(t, b.call(t, other, "GET", "/v2/requests/"+r.RequestID, nil), 404)
	requireCode(t, b.call(t, b.phone, "POST", target, decision), 200)
	requireCode(t, b.call(t, other, "GET", "/v2/requests/"+r.RequestID, nil), 404)
}

func TestResultKindCannotChangeAfterCreation(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	r := b.request(t, "a")
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, r)), 201)
	value := base64.StdEncoding.EncodeToString(make([]byte, 49))
	requireCode(t, b.call(t, b.phone, "POST", "/v2/approvals/"+r.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "approved", SealedResult: &value})), 400)
	stored, err := b.store.getRequest(t.Context(), r.RequestID)
	if err != nil || stored.State != "pending" || len(stored.Sealed) != 0 {
		t.Fatal("changed kind released old request", err)
	}
}

func TestSecretRequestValidationAndRegisteredAccess(t *testing.T) {
	b := secretBroker(t)
	r, _ := b.secret(t, "b", true)
	var original map[string]any
	if err := json.Unmarshal(encoded(t, r), &original); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"v", "requestId", "requesterId", "createdAt", "expiresAt", "reason", "hostId", "recipientKey", "intentSignature"} {
		for _, null := range []bool{false, true} {
			value := make(map[string]any)
			for k, v := range original {
				value[k] = v
			}
			if null {
				value[field] = nil
			} else {
				delete(value, field)
			}
			requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, value)), 400)
		}
	}
	for _, field := range []string{"publicKey", "account", "sourceAddresses", "durationSeconds"} {
		value := make(map[string]any)
		for k, v := range original {
			value[k] = v
		}
		value[field] = nil
		requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, value)), 400)
	}
	for _, edit := range []func(map[string]any){
		func(v map[string]any) { delete(v, "itemName") }, func(v map[string]any) { delete(v, "itemId") },
		func(v map[string]any) { v["itemName"] = nil }, func(v map[string]any) { v["itemId"] = nil },
		func(v map[string]any) { v["recipientKey"] = base64.StdEncoding.EncodeToString(make([]byte, 31)) },
		func(v map[string]any) { v["recipientKey"] = base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n" },
		func(v map[string]any) { v["itemName"] = "tampered" }, func(v map[string]any) { v["hostId"] = "test-host" },
	} {
		value := make(map[string]any)
		for k, v := range original {
			value[k] = v
		}
		edit(value)
		requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, value)), 400)
	}
	// An approved requester can ask for any vault entry.
	key := b.requester
	b.requester = makeKey(t, false)
	enrollment := api.RequesterRegistration{V: 1, ID: "ungranted", Label: "New requester", PublicKey: string(ssh.MarshalAuthorizedKey(b.requester.signer.PublicKey()))}
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requesters", encoded(t, enrollment)), 200)
	requireCode(t, b.call(t, b.phone, "POST", "/v2/enrollments/ungranted/result", encoded(t, api.EnrollmentDecision{V: 1, ExpiresAt: b.clock.Load() + enrollmentLifetime, Fingerprint: ssh.FingerprintSHA256(b.requester.signer.PublicKey()), Decision: "approved"})), 200)
	r.RequesterID = "ungranted"
	b.signSecret(t, &r)
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, r)), 201)
	b.requester = key
}

func TestSecretResultValidationAndPendingExpiry(t *testing.T) {
	b := secretBroker(t)
	r, _ := b.secret(t, "c", true)
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, r)), 201)
	target := "/v2/approvals/" + r.RequestID + "/result"
	for _, size := range []int{0, 48, 32817} {
		value := base64.StdEncoding.EncodeToString(make([]byte, size))
		requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, api.Decision{V: 1, Decision: "approved", SealedResult: &value})), 400)
	}
	for _, value := range []string{"not-base64", base64.StdEncoding.EncodeToString(make([]byte, 49)) + "\n"} {
		requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, api.Decision{V: 1, Decision: "approved", SealedResult: &value})), 400)
	}
	certificate := "wrong-kind"
	requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &certificate})), 400)
	value := base64.StdEncoding.EncodeToString(make([]byte, 32816))
	requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &certificate, SealedResult: &value})), 400)
	// The broker accepts any bounded opaque bytes; it never attempts to open them.
	requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, api.Decision{V: 1, Decision: "approved", SealedResult: &value})), 200)
	r, _ = b.secret(t, "d", false)
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, r)), 201)
	b.clock.Store(r.ExpiresAt)
	requireCode(t, b.call(t, b.phone, "POST", "/v2/approvals/"+r.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "approved", SealedResult: &value})), 409)
	stored, err := b.store.getRequest(t.Context(), r.RequestID)
	if err != nil || stored.State != "expired" || len(stored.Sealed) != 0 {
		t.Fatal("late result stored", err)
	}
}

func TestCatalogRoutesAreRemoved(t *testing.T) {
	b := secretBroker(t)
	for _, route := range []struct {
		method, path string
		key          testKey
	}{
		{"GET", "/v2/hosts", b.requester}, {"GET", "/v2/catalogs/test-vault", b.requester},
		{"GET", "/v2/catalogs/test-vault/status", b.phone}, {"PUT", "/v2/catalogs/test-vault", b.phone},
		{"DELETE", "/v2/catalogs/test-vault", b.phone},
	} {
		requireCode(t, b.call(t, route.key, route.method, route.path, nil), 404)
	}
	var exists bool
	if err := b.store.read.QueryRowContext(t.Context(), "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name='metadata_catalogs')").Scan(&exists); err != nil || exists {
		t.Fatal("catalog storage remains", err)
	}
}

func TestSecretDenialsAreKindSpecificAndImmutable(t *testing.T) {
	for _, code := range []string{"name_mismatch", "item_not_found"} {
		t.Run(code, func(t *testing.T) {
			b := secretBroker(t)
			r, _ := b.secret(t, "e", true)
			requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, r)), 201)
			target := "/v2/approvals/" + r.RequestID + "/result"
			note := "PRIVATE DENIAL NOTE"
			d := api.Decision{V: 1, Decision: "denied", DenialCode: &code, DenialReason: &note}
			requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, d)), 200)
			restartBroker(t, b)
			requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, d)), 200)
			d.DenialReason = nil
			requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, d)), 409)
			if strings.Contains(b.logs.String(), note) {
				t.Fatal("denial note leaked")
			}
			if _, _, err := validDecisionKind(encoded(t, d), "ssh"); err == nil {
				t.Fatal("secret denial accepted for SSH")
			}
		})
	}
}

func TestSecretResultAtomicityAndConcurrentDecisions(t *testing.T) {
	b := secretBroker(t)
	r, _ := b.secret(t, "f", false)
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, r)), 201)
	target := "/v2/approvals/" + r.RequestID + "/result"
	one, two := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 49)), base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 49))
	decision := api.Decision{V: 1, Decision: "approved", SealedResult: &one}
	if _, err := b.store.write.ExecContext(t.Context(), `CREATE TRIGGER refuse_sealed BEFORE INSERT ON artifacts BEGIN SELECT RAISE(ABORT,'PRIVATE STORAGE ERROR'); END`); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, decision)), 500)
	stored, err := b.store.getRequest(t.Context(), r.RequestID)
	if err != nil || stored.State != "pending" || len(stored.Sealed) != 0 || len(stored.Decision) != 0 {
		t.Fatal("result did not roll back", err)
	}
	if _, err := b.store.write.ExecContext(t.Context(), "DROP TRIGGER refuse_sealed"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for _, value := range []string{one, two} {
		wg.Go(func() {
			d := api.Decision{V: 1, Decision: "approved", SealedResult: &value}
			codes <- b.call(t, b.phone, "POST", target, encoded(t, d)).Code
		})
	}
	wg.Wait()
	close(codes)
	counts := map[int]int{}
	for code := range codes {
		counts[code]++
	}
	if counts[200] != 1 || counts[409] != 1 {
		t.Fatal("non-atomic decisions", counts)
	}
	if len(auditEvents(t, b.logs.String(), "secret.result.stored")) != 1 {
		t.Fatal("duplicate release event")
	}
	if strings.Contains(b.logs.String(), "PRIVATE STORAGE ERROR") {
		t.Fatal("database error leaked")
	}
}
