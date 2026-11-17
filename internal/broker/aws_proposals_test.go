package broker

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"golang.org/x/crypto/ssh"
)

const awsProposalRoute = "/v1/aws/profile-proposals"

func (b *testBroker) awsProposal(t *testing.T, id string) api.AWSProfileProposal {
	t.Helper()
	data, err := os.ReadFile("../../fixtures/vectors/aws-proposal-go.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Proposal api.AWSProfileProposal `json:"proposal"`
	}
	if err = json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	p := fixture.Proposal
	p.ProposalID = strings.Repeat(id, 32)
	p.AuthorID = "test-agent"
	p.CreatedAt = b.clock.Load()
	p.ExpiresAt = p.CreatedAt + 900
	intent, err := intents.AWSProfileProposal(p, b.config.AdvertisedOrigin)
	if err != nil {
		t.Fatal(err)
	}
	p.IntentSignature = b.requester.raw(t, intent.Message())
	return p
}
func TestAWSProposalDelivery(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	p := b.awsProposal(t, "a")
	body := encoded(t, p)
	target := awsProposalRoute + "/" + p.ProposalID
	requireCode(t, b.call(t, b.requester, "POST", awsProposalRoute, body), 201)
	requireCode(t, b.call(t, b.requester, "POST", awsProposalRoute, body), 200)
	requireCode(t, b.call(t, b.requester, "GET", awsProposalRoute, nil), 403)
	phone := b.call(t, b.phone, "GET", target, nil)
	requireCode(t, phone, 200)
	var state api.AWSProposalState
	if err := api.DecodeV1(phone.Body.Bytes(), &state); err != nil || state.Proposal == nil || !bytes.Equal(state.Proposal.IntentSignature, p.IntentSignature) {
		t.Fatal("proposal not preserved", err)
	}
	author := b.call(t, b.requester, "GET", target, nil)
	requireCode(t, author, 200)
	if err := api.DecodeV1(author.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(author.Body.String(), "intentSignature") {
		t.Fatal("body in requester status")
	}
	queue := b.call(t, b.phone, "GET", awsProposalRoute, nil)
	requireCode(t, queue, 200)
	if !strings.Contains(queue.Body.String(), p.ProposalID) {
		t.Fatal("missing queue entry")
	}
	decision := encoded(t, api.AWSProposalDecision{V: 1, Decision: "accepted"})
	requireCode(t, b.call(t, b.requester, "POST", target+"/decision", decision), 403)
	var wg sync.WaitGroup
	codes := make(chan int, 8)
	for range 8 {
		wg.Go(func() { codes <- b.call(t, b.phone, "POST", target+"/decision", decision).Code })
	}
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != 200 {
			t.Fatal(code)
		}
	}
	requireCode(t, b.call(t, b.phone, "POST", target+"/decision", encoded(t, api.AWSProposalDecision{V: 1, Decision: "denied"})), 409)
	if err := b.store.Close(); err != nil {
		t.Fatal(err)
	}
	var err error
	b.store, err = Open(t.Context(), b.config.StateDir, b.config.BrokerID)
	if err != nil {
		t.Fatal(err)
	}
	b.server.store = b.store
	// Exact replay survives restart and expiry; a new acceptance after expiry cannot.
	b.clock.Store(p.ExpiresAt)
	requireCode(t, b.call(t, b.phone, "POST", target+"/decision", decision), 200)
	requireCode(t, b.call(t, b.requester, "POST", awsProposalRoute, body), 200)
	other := b.awsProposal(t, "b")
	requireCode(t, b.call(t, b.requester, "POST", awsProposalRoute, encoded(t, other)), 201)
	b.clock.Store(other.ExpiresAt)
	requireCode(t, b.call(t, b.phone, "POST", awsProposalRoute+"/"+other.ProposalID+"/decision", decision), 409)
	if strings.Contains(b.logs.String(), "ssoStartUrl") || strings.Contains(b.logs.String(), "RogerAcmeDns") || strings.Contains(b.logs.String(), "intentSignature") {
		t.Fatal("proposal logged")
	}
}
func TestAWSProposalRejectsForgeryAndRevocation(t *testing.T) {
	for _, variant := range []string{"author", "signature", "settings", "grants", "audience", "mixed", "expired", "future"} {
		t.Run(variant, func(t *testing.T) {
			b := setupBroker(t)
			b.register(t)
			p := b.awsProposal(t, "c")
			switch variant {
			case "author":
				p.AuthorID = "other"
			case "signature":
				p.IntentSignature[0] ^= 1
			case "settings":
				p.Profile = bytes.ReplaceAll(p.Profile, []byte("ACME DNS"), []byte("different"))
			case "grants":
				p.RequestedGrants = []string{"forged"}
			case "audience":
				intent, err := intents.AWSProfileProposal(p, "https://other.example")
				if err != nil {
					t.Fatal(err)
				}
				p.IntentSignature = b.requester.raw(t, intent.Message())
			case "expired":
				b.clock.Store(p.ExpiresAt)
			case "future":
				b.clock.Store(p.CreatedAt - 91)
			}
			body := encoded(t, p)
			if variant == "mixed" {
				body = append([]byte(`{"hostId":"test-host",`), body[1:]...)
			}
			r := b.call(t, b.requester, "POST", awsProposalRoute, body)
			if r.Code < 400 {
				t.Fatal("forgery accepted", variant)
			}
		})
	}
	b := setupBroker(t)
	b.register(t)
	p := b.awsProposal(t, "d")
	body := encoded(t, p)
	requireCode(t, b.call(t, b.requester, "POST", awsProposalRoute, body), 201)
	changed := p
	changed.RequestedGrants = []string{}
	changed.Nonce = bytes.Repeat([]byte{9}, 32)
	intent, err := intents.AWSProfileProposal(changed, b.config.AdvertisedOrigin)
	if err != nil {
		t.Fatal(err)
	}
	changed.IntentSignature = b.requester.raw(t, intent.Message())
	requireCode(t, b.call(t, b.requester, "POST", awsProposalRoute, encoded(t, changed)), 409)
	other := makeKey(t, false)
	// A separately approved requester cannot read another author's status.
	reg := api.RequesterRegistration{V: 1, ID: "other", Label: "Other", PublicKey: string(ssh.MarshalAuthorizedKey(other.signer.PublicKey()))}
	requireCode(t, b.call(t, other, "POST", "/v1/requesters", encoded(t, reg)), 200)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/enrollments/other/result", encoded(t, api.EnrollmentDecision{V: 1, Decision: "approved", Hosts: []string{"test-host"}})), 200)
	requireCode(t, b.call(t, other, "GET", awsProposalRoute+"/"+p.ProposalID, nil), 403)
	if _, err = b.store.write.ExecContext(t.Context(), "UPDATE requester_enrollments SET state='denied' WHERE id='test-agent'"); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, b.requester, "GET", awsProposalRoute+"/"+p.ProposalID, nil), 403)
	requireCode(t, b.call(t, b.phone, "POST", awsProposalRoute+"/"+p.ProposalID+"/decision", encoded(t, api.AWSProposalDecision{V: 1, Decision: "accepted"})), 403)
}

func TestAWSProposalV6MigrationAndLimits(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	request := b.request(t, "a")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, request)), 201)
	if _, err := b.store.write.ExecContext(t.Context(), "DROP TABLE aws_profile_proposals; PRAGMA user_version=6;"); err != nil {
		t.Fatal(err)
	}
	restartBroker(t, b)
	requireCode(t, b.call(t, b.requester, "GET", "/v1/requests/"+request.RequestID, nil), 200)
	b.server.config.Limits.PendingPerRequester = 1
	p := b.awsProposal(t, "a")
	requireCode(t, b.call(t, b.requester, "POST", awsProposalRoute, encoded(t, p)), 201)
	other := b.awsProposal(t, "b")
	requireCode(t, b.call(t, b.requester, "POST", awsProposalRoute, encoded(t, other)), 429)
	// Idempotent retry does not consume another admission slot.
	requireCode(t, b.call(t, b.requester, "POST", awsProposalRoute, encoded(t, p)), 200)
	if _, err := b.store.write.ExecContext(t.Context(), "UPDATE phones SET revoked=1"); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, b.phone, "GET", awsProposalRoute, nil), 401)
	requireCode(t, b.call(t, b.requester, "POST", awsProposalRoute, encoded(t, other)), 403)
}

func TestAWSProposalPhoneIsolationStrictDecisionsAndConflictingRace(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	p := b.awsProposal(t, "e")
	requireCode(t, b.call(t, b.requester, "POST", awsProposalRoute, encoded(t, p)), 201)
	target := awsProposalRoute + "/" + p.ProposalID
	other, ca := makeKey(t, true), makeKey(t, true)
	if _, err := b.store.write.ExecContext(t.Context(), "INSERT INTO setup_windows(id,expires) VALUES ('second',1300)"); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, other, "POST", "/v1/phones", registration(t, other, ca)), 200)
	requireCode(t, b.call(t, other, "GET", target, nil), 403)
	requireCode(t, b.call(t, other, "POST", target+"/decision", []byte(`{"v":1,"decision":"accepted"}`)), 403)
	queue := b.call(t, other, "GET", awsProposalRoute, nil)
	requireCode(t, queue, 200)
	if strings.Contains(queue.Body.String(), p.ProposalID) {
		t.Fatal("another phone saw proposal")
	}
	for _, body := range []string{`{"v":1,"decision":"accepted","hosts":[]}`, `{"v":1,"decision":"accepted","decision":"denied"}`, `{"v":1,"decision":null}`, `{"v":1}`, `{"v":1,"decision":"approved"}`} {
		requireCode(t, b.call(t, b.phone, "POST", target+"/decision", []byte(body)), 400)
	}
	requireCode(t, b.call(t, b.phone, "GET", awsProposalRoute, []byte(`{}`)), 400)
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for _, decision := range []string{"accepted", "denied"} {
		wg.Go(func() {
			codes <- b.call(t, b.phone, "POST", target+"/decision", encoded(t, api.AWSProposalDecision{V: 1, Decision: decision})).Code
		})
	}
	wg.Wait()
	close(codes)
	var success, conflict int
	for code := range codes {
		if code == 200 {
			success++
		} else if code == 409 {
			conflict++
		} else {
			t.Fatal(code)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatal("conflicting decisions were not exclusive")
	}
}
