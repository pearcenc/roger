package broker

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
)

func (b *testBroker) awsRequest(t *testing.T, id string) api.AWSRequest {
	t.Helper()
	r := api.AWSRequest{V: 1, Operation: "aws-session", RequestID: strings.Repeat(id, 32),
		Nonce: bytes.Repeat([]byte{1}, 32), RequesterID: "test-agent", CreatedAt: b.clock.Load(),
		ExpiresAt: b.clock.Load() + 300, ProfileID: "acme-dns", ProfileRevision: bytes.Repeat([]byte{2}, 32),
		Duration: 900, Reason: "NEVER LOG AWS REASON", RecipientKey: bytes.Repeat([]byte{3}, 32)}
	intent, err := intents.AWS(r, b.config.AdvertisedOrigin)
	if err != nil {
		t.Fatal(err)
	}
	r.IntentSignature = b.requester.raw(t, intent.Message())
	return r
}

func TestAWSRequestSealedDeliveryAndIsolation(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	r := b.awsRequest(t, "a")
	body := encoded(t, r)
	requireCode(t, b.call(t, b.requester, "POST", "/v1/aws/requests", body), 201)
	requireCode(t, b.call(t, b.requester, "POST", "/v1/aws/requests", body), 200)
	requireCode(t, b.call(t, b.requester, "GET", "/v1/aws/approvals", nil), 403)
	queue := b.call(t, b.phone, "GET", "/v1/aws/approvals", nil)
	requireCode(t, queue, 200)
	if !strings.Contains(queue.Body.String(), r.RequestID) {
		t.Fatal("missing AWS request")
	}
	approval := b.call(t, b.phone, "GET", "/v1/aws/approvals/"+r.RequestID, nil)
	requireCode(t, approval, 200)
	var value api.AWSApproval
	if err := api.DecodeV1(approval.Body.Bytes(), &value); err != nil || value.Request.Reason != r.Reason {
		t.Fatal(err)
	}
	sealed := bytes.Repeat([]byte{9}, 49)
	text := base64.StdEncoding.EncodeToString(sealed)
	decision := encoded(t, api.Decision{V: 1, Decision: "approved", SealedResult: &text})
	requireCode(t, b.call(t, b.phone, "POST", "/v1/aws/approvals/"+r.RequestID+"/result", decision), 200)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/aws/approvals/"+r.RequestID+"/result", decision), 200)
	status := b.call(t, b.requester, "GET", "/v1/aws/requests/"+r.RequestID, nil)
	requireCode(t, status, 200)
	var state api.State
	if err := api.DecodeV1(status.Body.Bytes(), &state); err != nil || state.State != "released" || state.SealedResult != text {
		t.Fatal(err, status.Body.String())
	}
	if strings.Contains(b.logs.String(), r.Reason) || strings.Contains(b.logs.String(), text) {
		t.Fatal("AWS material logged")
	}
}

func TestAWSRequestRejectsForgeryRevocationAndInvalidDecisions(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	for name, test := range map[string]struct {
		id     string
		mutate func(*api.AWSRequest)
	}{
		"signature": {"b", func(r *api.AWSRequest) { r.IntentSignature[0] ^= 1 }},
		"requester": {"c", func(r *api.AWSRequest) { r.RequesterID = "other" }},
		"duration":  {"d", func(r *api.AWSRequest) { r.Duration = 3600 }},
	} {
		t.Run(name, func(t *testing.T) {
			r := b.awsRequest(t, test.id)
			test.mutate(&r)
			if response := b.call(t, b.requester, "POST", "/v1/aws/requests", encoded(t, r)); response.Code < 400 {
				t.Fatal("forgery accepted")
			}
		})
	}
	r := b.awsRequest(t, "f")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/aws/requests", encoded(t, r)), 201)
	for _, invalid := range []string{
		`{"v":1,"decision":"approved"}`,
		`{"v":1,"decision":"approved","sealedResult":"AA=="}`,
		`{"v":1,"decision":"denied","denialCode":"item_not_found"}`,
		`{"v":1,"decision":"denied","denialCode":null}`,
	} {
		requireCode(t, b.call(t, b.phone, "POST", "/v1/aws/approvals/"+r.RequestID+"/result", []byte(invalid)), 400)
	}
	if _, err := b.store.write.ExecContext(t.Context(), "UPDATE phones SET revoked=1"); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, b.requester, "POST", "/v1/aws/requests", encoded(t, b.awsRequest(t, "e"))), 403)
	requireCode(t, b.call(t, b.phone, "GET", "/v1/aws/approvals", nil), 401)
}
