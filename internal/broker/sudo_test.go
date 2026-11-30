package broker

import (
	"crypto/rand"
	"strings"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

func TestSudoApprovalLifecycle(t *testing.T) {
	t.Parallel()
	b := setupBroker(t)
	b.register(t)
	ordinary := b.request(t, "a")
	request := api.SudoRequest{
		Operation: api.SudoOperation, V: 1, RequestID: ordinary.RequestID, RequesterID: ordinary.RequesterID,
		HostID: ordinary.HostID, CreatedAt: ordinary.CreatedAt, ExpiresAt: ordinary.ExpiresAt,
		PublicKey: ordinary.PublicKey, Invoker: "agent", CallbackAccount: "_roger_callback", Terminal: "/dev/ttys001",
	}
	intent, err := intents.Sudo(request, b.config.AdvertisedOrigin)
	if err != nil {
		t.Fatal(err)
	}
	request.IntentSignature = b.requester.raw(t, intent.Message())
	submit := func(r api.SudoRequest, want int) {
		t.Helper()
		requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, r)), want)
	}
	tampered := request
	tampered.Terminal = "/dev/ttys002"
	submit(tampered, 400)
	submit(request, 201)
	submit(request, 200)
	other := makeKey(t, false)
	otherFingerprint := ssh.FingerprintSHA256(other.signer.PublicKey())
	requireCode(t, b.call(t, other, "POST", "/v2/requesters", encoded(t, api.RequesterRegistration{
		V: 1, ID: "other", Label: "Other", PublicKey: string(ssh.MarshalAuthorizedKey(other.signer.PublicKey())),
	})), 200)
	requireCode(t, b.call(t, b.phone, "POST", "/v2/enrollments/other/result", encoded(t, api.EnrollmentDecision{
		V: 1, ExpiresAt: b.clock.Load() + enrollmentLifetime, Fingerprint: otherFingerprint, Decision: "approved",
	})), 200)
	requireCode(t, b.call(t, other, "GET", "/v2/requests/"+request.RequestID, nil), 404)
	leaf, err := parseKey(request.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := ssh.Certificate{
		Key: leaf, Serial: 1, CertType: ssh.UserCert, KeyId: intent.KeyID(),
		ValidPrincipals: []string{intent.Principal()}, ValidAfter: b.clock.Load() - wire.CertificateBackdateSeconds,
		ValidBefore: request.ExpiresAt,
		Permissions: ssh.Permissions{CriticalOptions: map[string]string{"source-address": wire.SudoSourceAddress}},
	}
	sign := func(c ssh.Certificate, ca ssh.Signer) string {
		t.Helper()
		if err := c.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(&c)))
	}
	result := "/v2/approvals/" + request.RequestID + "/result"
	approve := func(certificate string, want int) {
		t.Helper()
		requireCode(t, b.call(t, b.phone, "POST", result, encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &certificate})), want)
	}
	shell := cert
	shell.KeyId = "roger:" + request.RequestID
	shell.ValidPrincipals = []string{request.HostID + ":" + request.CallbackAccount}
	shell.Extensions = map[string]string{"permit-pty": ""}
	approve(sign(shell, b.ca.signer), 400)
	mismatch := cert
	mismatch.KeyId = "roger:sudo-auth:" + request.RequestID + ":" + strings.Repeat("0", 64)
	approve(sign(mismatch, b.ca.signer), 400)
	approve(sign(cert, makeKey(t, true).signer), 400)
	approved := sign(cert, b.ca.signer)
	approve(approved, 200)
	approve(approved, 200)
	requireCode(t, b.call(t, b.phone, "POST", result, encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: ptr("user_denied")})), 409)
	response := b.call(t, b.requester, "GET", "/v2/requests/"+request.RequestID, nil)
	requireCode(t, response, 200)
	var state api.State
	if err := api.Decode(response.Body.Bytes(), &state); err != nil || state.State != "issued" || state.Certificate != approved {
		t.Fatalf("owner never received the committed certificate: %v", err)
	}
	if len(auditEvents(t, b.logs.String(), "sudo.certificate.stored")) != 1 ||
		strings.Contains(b.logs.String(), request.Terminal) || strings.Contains(b.logs.String(), approved) {
		t.Fatal("unexpected sudo audit delivery or disclosure")
	}
	ordinary = b.request(t, "b")
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, ordinary)), 201)
	cert.Key = parseTestLeaf(t, ordinary.PublicKey)
	cert.KeyId = "roger:sudo-auth:" + ordinary.RequestID + ":" + strings.Repeat("0", 64)
	sudoCertificate := sign(cert, b.ca.signer)
	requireCode(t, b.call(t, b.phone, "POST", "/v2/approvals/"+ordinary.RequestID+"/result",
		encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &sudoCertificate})), 400)
}

func parseTestLeaf(t *testing.T, text string) ssh.PublicKey {
	t.Helper()
	key, err := parseKey(text)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
