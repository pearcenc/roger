package broker

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"golang.org/x/crypto/ssh"
)

func TestDynamicRequesterEnrollment(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	agent := makeKey(t, false)
	body := encoded(t, api.RequesterRegistration{V: 1, ID: "dynamic-agent", Label: "My agent", PublicKey: string(ssh.MarshalAuthorizedKey(agent.signer.PublicKey()))})
	for range 2 {
		response := b.call(t, agent, "POST", "/v1/requesters", body)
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
	requireCode(t, b.call(t, agent, "POST", "/v1/requests", encoded(t, pendingRequest)), 403)
	// Possession of an unknown key and a claimed name grants no access.
	if r := b.call(t, agent, "GET", "/v1/hosts", nil); r.Code != 403 {
		t.Fatal(r.Code)
	}
	if r := b.call(t, agent, "GET", "/v1/requesters/me", nil); r.Code != 200 {
		t.Fatal(r.Code)
	}
	if r := b.call(t, b.requester, "POST", "/v1/requesters", body); r.Code != 401 {
		t.Fatal(r.Code)
	}
	var queue api.Enrollments
	r := b.call(t, b.phone, "GET", "/v1/enrollments", nil)
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &queue) != nil || len(queue.Enrollments) != 1 {
		t.Fatal(r.Code, r.Body.String())
	}
	if queue.Enrollments[0].Fingerprint != ssh.FingerprintSHA256(agent.signer.PublicKey()) {
		t.Fatal("wrong key")
	}
	decision := encoded(t, api.EnrollmentDecision{V: 1, Decision: "approved", Hosts: []string{"test-host"}})
	if r = b.call(t, agent, "POST", "/v1/enrollments/dynamic-agent/result", decision); r.Code != 403 {
		t.Fatal(r.Code)
	}
	for range 2 {
		r = b.call(t, b.phone, "POST", "/v1/enrollments/dynamic-agent/result", decision)
		if r.Code != 200 {
			t.Fatal(r.Code, r.Body.String())
		}
	}
	if r = b.call(t, b.phone, "GET", "/v1/enrollments", nil); r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &queue) != nil || len(queue.Enrollments) != 0 {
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
	restarted, err := New(b.config, b.server.registry, b.store, &b.logs)
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = b.clock.Load
	b.server = restarted
	if r = b.call(t, agent, "GET", "/v1/hosts", nil); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	request := b.request(t, "d")
	request.RequesterID = "dynamic-agent"
	intent, err := intents.Certificate(request, b.config.AdvertisedOrigin)
	if err != nil {
		t.Fatal(err)
	}
	request.IntentSignature = agent.raw(t, intent.Message())
	if r = b.call(t, agent, "POST", "/v1/requests", encoded(t, request)); r.Code != http.StatusCreated {
		t.Fatal(r.Code, r.Body.String())
	}
	changed := encoded(t, api.RequesterRegistration{V: 1, ID: "dynamic-agent", Label: "Renamed", PublicKey: string(ssh.MarshalAuthorizedKey(agent.signer.PublicKey()))})
	if r = b.call(t, agent, "POST", "/v1/requesters", changed); r.Code != 409 {
		t.Fatal(r.Code)
	}
	denial := encoded(t, api.EnrollmentDecision{V: 1, Decision: "denied", Hosts: []string{}})
	if r = b.call(t, b.phone, "POST", "/v1/enrollments/dynamic-agent/result", denial); r.Code != 409 {
		t.Fatal(r.Code)
	}
}
func TestEnrollmentDenialAndRouting(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	agent := makeKey(t, false)
	v := api.RequesterRegistration{V: 1, ID: "new-agent", Label: "Agent", PublicKey: string(ssh.MarshalAuthorizedKey(agent.signer.PublicKey()))}
	v.CAFingerprint = "SHA256:unknown"
	if r := b.call(t, agent, "POST", "/v1/requesters", encoded(t, v)); r.Code != 403 {
		t.Fatal(r.Code)
	}
	v.CAFingerprint = ""
	if r := b.call(t, agent, "POST", "/v1/requesters", encoded(t, v)); r.Code != 200 {
		t.Fatal(r.Code)
	}
	otherPhone := makeKey(t, true)
	// A second paired phone cannot decide the first phone's enrollment.
	otherCA := makeKey(t, true)
	_, err := b.store.write.ExecContext(t.Context(), "INSERT INTO setup_windows(id,expires) VALUES ('other',1300)")
	if err != nil {
		t.Fatal(err)
	}
	registration := api.Registration{V: 1, DeviceLabel: "Other", TransportKey: string(ssh.MarshalAuthorizedKey(otherPhone.signer.PublicKey())), CAKey: string(ssh.MarshalAuthorizedKey(otherCA.signer.PublicKey()))}
	if r := b.call(t, otherPhone, "POST", "/v1/phones", encoded(t, registration)); r.Code != 200 {
		t.Fatal(r.Code, r.Body.String())
	}
	denial := encoded(t, api.EnrollmentDecision{V: 1, Decision: "denied", Hosts: []string{}})
	if r := b.call(t, otherPhone, "POST", "/v1/enrollments/new-agent/result", denial); r.Code != 403 {
		t.Fatal(r.Code)
	}
	invalid := encoded(t, api.EnrollmentDecision{V: 1, Decision: "approved", Hosts: []string{"unknown-host"}})
	if r := b.call(t, b.phone, "POST", "/v1/enrollments/new-agent/result", invalid); r.Code != 403 {
		t.Fatal(r.Code)
	}
	if r := b.call(t, b.phone, "POST", "/v1/enrollments/new-agent/result", denial); r.Code != 200 {
		t.Fatal(r.Code)
	}
	if r := b.call(t, agent, "GET", "/v1/hosts", nil); r.Code != 403 {
		t.Fatal(r.Code)
	}
	// A claimed existing ID cannot replace a provisioned requester.
	v.ID = "test-agent"
	if r := b.call(t, agent, "POST", "/v1/requesters", encoded(t, v)); r.Code != 409 {
		t.Fatal(r.Code)
	}
}
