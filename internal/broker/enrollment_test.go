package broker

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"golang.org/x/crypto/ssh"
)

func TestRequesterRevocationWakesPollAndPreventsReenrollment(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	request := b.request(t, "d")
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, request)), 201)
	secret, _ := b.secret(t, "e", false)
	secret.RequesterID = request.RequesterID
	b.signSecret(t, &secret)
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, secret)), 201)

	ids := []string{request.RequestID, secret.RequestID}
	done := make(chan int, len(ids))
	for _, id := range ids {
		poll := b.signed(t, b.requester, "GET", "/v2/requests/"+id+"?wait=30", nil).WithContext(t.Context())
		go func() {
			response := httptest.NewRecorder()
			b.server.ServeHTTP(response, poll)
			done <- response.Code
		}()
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		b.server.waitMu.Lock()
		subscribed := b.server.waiters[ids[0]] != nil && b.server.waiters[ids[1]] != nil
		b.server.waitMu.Unlock()
		if subscribed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("long polls did not start")
		}
		time.Sleep(time.Millisecond)
	}
	fingerprint := ssh.FingerprintSHA256(b.requester.signer.PublicKey())
	route := "/v2/enrollments/test-agent/revoke"
	body := encoded(t, api.RequesterRevocation{V: 1, Fingerprint: fingerprint})
	requireCode(t, b.call(t, b.requester, "POST", route, body), 403)
	requireCode(t, b.call(t, b.phone, "POST", route, body), 200)
	for range ids {
		select {
		case code := <-done:
			if code != 403 {
				t.Fatal("revoked waiter received a response", code)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("revocation did not wake result poll")
		}
	}
	restartBroker(t, b)
	requireCode(t, b.call(t, b.phone, "POST", route, body), 200)
	for _, id := range []string{"test-agent", "different-id"} {
		proposal := api.RequesterRegistration{V: 1, ID: id, Label: "Test agent", PublicKey: string(ssh.MarshalAuthorizedKey(b.requester.signer.PublicKey()))}
		requireCode(t, b.call(t, b.requester, "POST", "/v2/requesters", encoded(t, proposal)), 403)
	}
	fresh := makeKey(t, false)
	proposal := api.RequesterRegistration{V: 1, ID: "fresh-agent", Label: "Fresh agent", PublicKey: string(ssh.MarshalAuthorizedKey(fresh.signer.PublicKey()))}
	requireCode(t, b.call(t, fresh, "POST", "/v2/requesters", encoded(t, proposal)), 200)
	decision := api.EnrollmentDecision{V: 1, Decision: "approved", ExpiresAt: b.clock.Load() + enrollmentLifetime,
		Fingerprint: ssh.FingerprintSHA256(fresh.signer.PublicKey())}
	requireCode(t, b.call(t, b.phone, "POST", "/v2/enrollments/fresh-agent/result", encoded(t, decision)), 200)
	requireCode(t, b.call(t, fresh, "GET", "/v2/authority", nil), 200)
	for _, id := range ids {
		requireCode(t, b.call(t, fresh, "GET", "/v2/requests/"+id, nil), 404)
		stored, err := b.store.getRequest(t.Context(), id)
		if err != nil || stored.State != "expired" {
			t.Fatal("revocation left pending work", err)
		}
	}
}

func TestDynamicRequesterEnrollment(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	agent := makeKey(t, false)
	body := encoded(t, api.RequesterRegistration{V: 1, ID: "dynamic-agent", Label: "My agent", PublicKey: string(ssh.MarshalAuthorizedKey(agent.signer.PublicKey()))})
	for range 2 {
		response := b.call(t, agent, "POST", "/v2/requesters", body)
		if response.Code != 200 {
			t.Fatal(response.Code, response.Body.String())
		}
	}
	pendingRequest := b.request(t, "e")
	pendingRequest.RequesterID = "dynamic-agent"
	pendingIntent, err := intents.Certificate(pendingRequest, b.config.AdvertisedOrigin)
	if err != nil {
		t.Fatal(err)
	}
	pendingRequest.IntentSignature = agent.raw(t, pendingIntent.Message())
	requireCode(t, b.call(t, agent, "POST", "/v2/requests", encoded(t, pendingRequest)), 403)
	// Possession of an unknown key and a claimed name grants no access.
	if r := b.call(t, agent, "GET", "/v2/authority", nil); r.Code != 403 {
		t.Fatal(r.Code)
	}
	if r := b.call(t, agent, "GET", "/v2/requesters/me", nil); r.Code != 200 {
		t.Fatal(r.Code)
	}
	if r := b.call(t, b.requester, "POST", "/v2/requesters", body); r.Code != 401 {
		t.Fatal(r.Code)
	}
	var queue api.Enrollments
	r := b.call(t, b.phone, "GET", "/v2/enrollments", nil)
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &queue) != nil || len(queue.Enrollments) != 1 {
		t.Fatal(r.Code, r.Body.String())
	}
	if queue.Enrollments[0].Fingerprint != ssh.FingerprintSHA256(agent.signer.PublicKey()) {
		t.Fatal("wrong key")
	}
	decision := encoded(t, api.EnrollmentDecision{V: 1, ExpiresAt: b.clock.Load() + enrollmentLifetime, Fingerprint: ssh.FingerprintSHA256(agent.signer.PublicKey()), Decision: "approved"})
	if r = b.call(t, agent, "POST", "/v2/enrollments/dynamic-agent/result", decision); r.Code != 403 {
		t.Fatal(r.Code)
	}
	for range 2 {
		r = b.call(t, b.phone, "POST", "/v2/enrollments/dynamic-agent/result", decision)
		if r.Code != 200 {
			t.Fatal(r.Code, r.Body.String())
		}
	}
	if r = b.call(t, b.phone, "GET", "/v2/enrollments", nil); r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &queue) != nil || len(queue.Enrollments) != 0 {
		t.Fatal(r.Code, r.Body.String())
	}
	// Reopen SQLite and the server; approved grants must not depend on memory.
	if err := b.store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(t.Context(), b.config.StateDir, b.config.BrokerID)
	if err != nil {
		t.Fatal(err)
	}
	b.store = reopened
	restarted, err := New(b.config, b.store, &b.logs)
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = b.clock.Load
	b.server = restarted
	if r = b.call(t, agent, "GET", "/v2/authority", nil); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	request := b.request(t, "d")
	request.RequesterID = "dynamic-agent"
	intent, err := intents.Certificate(request, b.config.AdvertisedOrigin)
	if err != nil {
		t.Fatal(err)
	}
	request.IntentSignature = agent.raw(t, intent.Message())
	if r = b.call(t, agent, "POST", "/v2/requests", encoded(t, request)); r.Code != http.StatusCreated {
		t.Fatal(r.Code, r.Body.String())
	}
	changed := encoded(t, api.RequesterRegistration{V: 1, ID: "dynamic-agent", Label: "Renamed", PublicKey: string(ssh.MarshalAuthorizedKey(agent.signer.PublicKey()))})
	if r = b.call(t, agent, "POST", "/v2/requesters", changed); r.Code != 409 {
		t.Fatal(r.Code)
	}
	denial := encoded(t, api.EnrollmentDecision{V: 1, ExpiresAt: b.clock.Load() + enrollmentLifetime, Fingerprint: ssh.FingerprintSHA256(agent.signer.PublicKey()), Decision: "denied"})
	if r = b.call(t, b.phone, "POST", "/v2/enrollments/dynamic-agent/result", denial); r.Code != 409 {
		t.Fatal(r.Code)
	}
}

func TestEnrollmentExpiryRequiresFreshReview(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	agent := makeKey(t, false)
	key := agent.signer.PublicKey()
	fingerprint := ssh.FingerprintSHA256(key)
	proposal := api.RequesterRegistration{V: 1, ID: "new-agent", Label: "Agent", PublicKey: string(ssh.MarshalAuthorizedKey(key))}
	target := "/v2/enrollments/new-agent/result"
	register := func() api.Enrollment {
		t.Helper()
		response := b.call(t, agent, "POST", "/v2/requesters", encoded(t, proposal))
		requireCode(t, response, 200)
		var result api.Enrollment
		if err := api.Decode(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := register()
	decision := api.EnrollmentDecision{V: 1, Fingerprint: fingerprint, ExpiresAt: first.ExpiresAt, Decision: "approved"}
	b.clock.Store(first.ExpiresAt)
	expired := b.call(t, b.phone, "POST", target, encoded(t, decision))
	requireCode(t, expired, 409)
	var failure api.Error
	if err := api.Decode(expired.Body.Bytes(), &failure); err != nil || failure.Error.Code != "enrollment_expired" {
		t.Fatal("expired proposal did not return a terminal enrollment error", err)
	}
	second := register()
	requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, decision)), 409)
	requireCode(t, b.call(t, agent, "GET", "/v2/authority", nil), 403)
	decision.ExpiresAt = second.ExpiresAt
	requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, decision)), 200)
	b.clock.Store(second.ExpiresAt)
	restartBroker(t, b)
	requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, decision)), 200)
	requireCode(t, b.call(t, agent, "GET", "/v2/authority", nil), 200)
}
func TestEnrollmentDenialAndRouting(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	agent := makeKey(t, false)
	v := api.RequesterRegistration{V: 1, ID: "new-agent", Label: "Agent", PublicKey: string(ssh.MarshalAuthorizedKey(agent.signer.PublicKey()))}
	if r := b.call(t, agent, "POST", "/v2/requesters", encoded(t, v)); r.Code != 200 {
		t.Fatal(r.Code)
	}
	otherPhone := makeKey(t, true)
	otherCA := makeKey(t, true)
	requireCode(t, b.call(t, otherPhone, "POST", "/v2/phones", registration(t, otherPhone, otherCA)), 403)
	denial := encoded(t, api.EnrollmentDecision{V: 1, ExpiresAt: b.clock.Load() + enrollmentLifetime, Fingerprint: ssh.FingerprintSHA256(agent.signer.PublicKey()), Decision: "denied"})
	if r := b.call(t, otherPhone, "POST", "/v2/enrollments/new-agent/result", denial); r.Code != 401 {
		t.Fatal(r.Code)
	}
	if r := b.call(t, b.phone, "POST", "/v2/enrollments/new-agent/result", denial); r.Code != 200 {
		t.Fatal(r.Code)
	}
	if r := b.call(t, agent, "GET", "/v2/authority", nil); r.Code != 403 {
		t.Fatal(r.Code)
	}
	// A claimed existing ID cannot replace a provisioned requester.
	v.ID = "test-agent"
	if r := b.call(t, agent, "POST", "/v2/requesters", encoded(t, v)); r.Code != 409 {
		t.Fatal(r.Code)
	}
}
