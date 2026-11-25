package broker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/joshpearce/roger/internal/intents"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/sshcert"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

type testKey struct {
	signer ssh.Signer
	ed     ed25519.PrivateKey
	ec     *ecdsa.PrivateKey
}

func makeKey(t *testing.T, ec bool) testKey {
	t.Helper()
	var k testKey
	var err error
	if ec {
		k.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err == nil {
			k.signer, err = ssh.NewSignerFromKey(k.ec)
		}
	} else {
		_, k.ed, err = ed25519.GenerateKey(rand.Reader)
		if err == nil {
			k.signer, err = ssh.NewSignerFromKey(k.ed)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}
func (k testKey) raw(t *testing.T, message []byte) []byte {
	t.Helper()
	if k.ed != nil {
		return ed25519.Sign(k.ed, message)
	}
	hash := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, k.ec, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
}

type testBroker struct {
	server               *Server
	store                *Store
	config               Config
	requester, phone, ca testKey
	logs                 bytes.Buffer
	clock                atomic.Uint64
}

func setupBroker(t *testing.T) *testBroker {
	t.Helper()
	b := &testBroker{requester: makeKey(t, false), phone: makeKey(t, true), ca: makeKey(t, true)}
	b.clock.Store(1000)
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	b.config = Config{BrokerID: "test", AdvertisedOrigin: "https://broker.test", Listen: "127.0.0.1:0", StateDir: filepath.Join(root, "state")}
	b.config.Limits.PendingPerRequester = 5
	b.config.Limits.PendingTotal = 100
	b.config.Limits.CreatePerMinute = 20
	b.config.Hosts = []api.Host{{ID: "test-host", Name: "Test", Kind: "ssh", Address: "127.0.0.1", Port: 2222, CAFingerprint: ssh.FingerprintSHA256(b.ca.signer.PublicKey())}}
	registry, err := registryFromConfig(b.config)
	if err != nil {
		t.Fatal(err)
	}
	b.store, err = Open(t.Context(), b.config.StateDir, b.config.BrokerID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.store.Close() })
	b.server, err = New(b.config, registry, b.store, &b.logs)
	if err != nil {
		t.Fatal(err)
	}
	b.server.now = b.clock.Load
	if _, err = b.store.write.ExecContext(t.Context(), "INSERT INTO setup_windows(id,expires) VALUES ('test',1300)"); err != nil {
		t.Fatal(err)
	}
	return b
}
func (b *testBroker) signed(t *testing.T, key testKey, method, target string, body []byte) *http.Request {
	t.Helper()
	request := httptest.NewRequest(method, b.config.AdvertisedOrigin+target, bytes.NewReader(body))
	timestamp := b.clock.Load()
	fp := ssh.FingerprintSHA256(key.signer.PublicKey())
	message, err := wire.HTTPAuthMessage(wire.HTTPAuthFields{Audience: b.config.AdvertisedOrigin, Key: fp, Method: method, Target: target, TS: timestamp, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", fmt.Sprintf("Roger1 key=\"%s\", ts=\"%d\", sig=\"%s\"", fp, timestamp, base64.StdEncoding.EncodeToString(key.raw(t, message))))
	return request
}
func (b *testBroker) call(t *testing.T, key testKey, method, target string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	response := httptest.NewRecorder()
	b.server.ServeHTTP(response, b.signed(t, key, method, target, body))
	return response
}
func encoded(t *testing.T, value any) []byte {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return body
}
func (b *testBroker) register(t *testing.T) {
	t.Helper()
	body := encoded(t, api.Registration{V: 1, DeviceLabel: "Phone", TransportKey: string(ssh.MarshalAuthorizedKey(b.phone.signer.PublicKey())), CAKey: string(ssh.MarshalAuthorizedKey(b.ca.signer.PublicKey()))})
	for i := 0; i < 2; i++ {
		response := b.call(t, b.phone, "POST", "/v1/phones", body)
		if response.Code != 200 {
			t.Fatal(response.Code, response.Body.String())
		}
	}
	// Queue tests use the same phone-approved enrollment as production.
	fp := ssh.FingerprintSHA256(b.requester.signer.PublicKey())
	if _, err := b.store.enrollment(t.Context(), fp); err == nil {
		return
	}
	enrollment := api.RequesterRegistration{V: 1, ID: "test-agent", Label: "Test agent", PublicKey: string(ssh.MarshalAuthorizedKey(b.requester.signer.PublicKey())), CAFingerprint: ssh.FingerprintSHA256(b.ca.signer.PublicKey())}
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requesters", encoded(t, enrollment)), 200)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/enrollments/test-agent/result", encoded(t, api.EnrollmentDecision{V: 1, Decision: "approved", Hosts: []string{"test-host"}})), 200)

}
func (b *testBroker) request(t *testing.T, id string) api.CertificateRequest {
	t.Helper()
	leaf := makeKey(t, false)
	r := api.CertificateRequest{V: 1, RequestID: strings.Repeat(id, 32), RequesterID: "test-agent", CreatedAt: b.clock.Load(), ExpiresAt: b.clock.Load() + 300, Reason: "NEVER LOG REASON", PublicKey: string(ssh.MarshalAuthorizedKey(leaf.signer.PublicKey())), HostID: "test-host", Account: "agent", SourceAddresses: []string{"192.0.2.9/32"}, DurationSeconds: wire.DefaultCertificateDurationSeconds}
	intent, err := intents.Certificate(r, b.config.AdvertisedOrigin)
	if err != nil {
		t.Fatal(err)
	}
	r.IntentSignature = b.requester.raw(t, intent.Message())
	return r
}
func (b *testBroker) certificate(t *testing.T, r api.CertificateRequest, serial uint64) string {
	t.Helper()
	leaf, err := parseKey(r.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: leaf, Serial: serial, CertType: ssh.UserCert, KeyId: "roger:" + r.RequestID, ValidPrincipals: []string{"test-host:agent"}, ValidAfter: b.clock.Load() - wire.CertificateBackdateSeconds, ValidBefore: b.clock.Load() + uint64(r.DurationSeconds), Permissions: ssh.Permissions{CriticalOptions: map[string]string{"source-address": "192.0.2.9/32"}, Extensions: map[string]string{"permit-pty": ""}}}
	if err = cert.SignCert(rand.Reader, b.ca.signer); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
}
func requireCode(t *testing.T, response *httptest.ResponseRecorder, want int) {
	t.Helper()
	if response.Code != want {
		t.Fatalf("status %d want %d: %s", response.Code, want, response.Body.String())
	}
}
func TestCertificateQueueAndDurability(t *testing.T) {
	for _, routing := range []string{"explicit", "default"} {
		t.Run(routing, func(t *testing.T) {
			t.Parallel()
			b := setupBroker(t)
			clearWindows(t, b)
			if routing == "default" {
				h := b.server.registry.Hosts["test-host"]
				h.CAFingerprint = ""
				b.server.registry.Hosts[h.ID] = h
			}
			b.register(t)
			restartBroker(t, b)
			r := b.request(t, "a")
			body := encoded(t, r)
			requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", body), 201)
			requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", body), 200)
			requireCode(t, b.call(t, b.requester, "GET", "/v1/approvals", nil), 403)
			response := b.call(t, b.phone, "GET", "/v1/approvals", nil)
			requireCode(t, response, 200)
			var pending api.Approvals
			if err := api.Decode(response.Body.Bytes(), &pending); err != nil || len(pending.Approvals) != 1 {
				t.Fatal(err, response.Body.String())
			}
			response = b.call(t, b.phone, "GET", "/v1/approvals/"+r.RequestID, nil)
			requireCode(t, response, 200)
			var approval api.Approval
			if err := api.Decode(response.Body.Bytes(), &approval); err != nil || !bytes.Equal(approval.Request, body) {
				t.Fatal(err, "immutable request changed")
			}
			cert := b.certificate(t, r, 42)
			decision := encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &cert})
			requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", decision), 200)
			requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", decision), 200)
			if err := b.store.Close(); err != nil {
				t.Fatal(err)
			}
			var err error
			b.store, err = Open(t.Context(), b.config.StateDir, b.config.BrokerID)
			if err != nil {
				t.Fatal(err)
			}
			b.server.store = b.store
			response = b.call(t, b.requester, "GET", "/v1/requests/"+r.RequestID, nil)
			requireCode(t, response, 200)
			var state api.State
			if err = api.Decode(response.Body.Bytes(), &state); err != nil || state.State != "issued" || state.Serial != "42" || state.Certificate != cert {
				t.Fatal(err, state)
			}
			b.clock.Store(1400)
			requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", decision), 200)
			requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", body), 200)
			if strings.Contains(b.logs.String(), "NEVER LOG REASON") {
				t.Fatal("reason leaked to service log")
			}
		})
	}
}

func TestDenialAndIdempotentConflict(t *testing.T) {
	t.Parallel()
	b := setupBroker(t)
	b.register(t)
	r := b.request(t, "b")
	body := encoded(t, r)
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", body), 201)
	code, note := "user_denied", "NEVER LOG NOTE\nUnicode 保留"
	decision := encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: &code, DenialReason: &note})
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", decision), 200)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", decision), 200)
	note += "!"
	changed := encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: &code, DenialReason: &note})
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", changed), 409)
	response := b.call(t, b.requester, "GET", "/v1/requests/"+r.RequestID, nil)
	var state api.State
	if err := api.Decode(response.Body.Bytes(), &state); err != nil || state.DenialReason == nil || *state.DenialReason != strings.TrimSuffix(note, "!") {
		t.Fatal(err, state)
	}
	if strings.Contains(b.logs.String(), "NEVER LOG") {
		t.Fatal("request text leaked to logs")
	}
}
func TestExpiryAndDecisionRace(t *testing.T) {
	t.Parallel()
	b := setupBroker(t)
	b.register(t)
	r := b.request(t, "c")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
	code := "user_denied"
	body := encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: &code})
	b.clock.Store(1300)
	response := b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", body)
	requireCode(t, response, 409)
	if !strings.Contains(response.Body.String(), "expired") {
		t.Fatal(response.Body.String())
	}
	b.clock.Store(1400)
	r = b.request(t, "d")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
	results := make(chan int, 2)
	var group sync.WaitGroup
	for _, note := range []string{"first", "second"} {
		group.Go(func() {
			decision := encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: &code, DenialReason: &note})
			results <- b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", decision).Code
		})
	}
	group.Wait()
	close(results)
	counts := map[int]int{}
	for status := range results {
		counts[status]++
	}
	if counts[200] != 1 || counts[409] != 1 {
		t.Fatal(counts)
	}
}
func TestAuthenticationAndIntentTampering(t *testing.T) {
	t.Parallel()
	b := setupBroker(t)
	b.register(t)
	request := httptest.NewRequest("GET", b.config.AdvertisedOrigin+"/v1/approvals", nil)
	response := httptest.NewRecorder()
	b.server.ServeHTTP(response, request)
	requireCode(t, response, 401)
	r := b.request(t, "e")
	r.Account = "root"
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 400)
	other := makeKey(t, false)
	requireCode(t, b.call(t, other, "GET", "/v1/hosts", nil), 401)
	for _, body := range []string{`{"v":1,"\u0076":1}`, `{"V":1}`, `{"v":1,"decision":"denied","denialCode":"user_denied","certificate":null}`, `{"v":1,"decision":"denied","denialCode":"user_denied","denialReason":" "}`} {
		requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+strings.Repeat("f", 32)+"/result", []byte(body)), 400)
	}
}
func FuzzAuthorization(f *testing.F) {
	f.Add("Roger1 key=\"SHA256:" + strings.Repeat("A", 43) + "\", ts=\"1000\", sig=\"" + base64.StdEncoding.EncodeToString(make([]byte, 64)) + "\"")
	f.Fuzz(func(t *testing.T, value string) { _, _, _, _ = parseAuth(value) })
}
func TestStoreWrongBroker(t *testing.T) {
	t.Parallel()
	directory := filepath.Join(t.TempDir(), "state")
	store, err := Open(context.Background(), directory, "one")
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	if store, err = Open(context.Background(), directory, "two"); err == nil {
		_ = store.Close()
		t.Fatal("database identity changed")
	}
}

func TestOtherPhoneAndInvalidArtifacts(t *testing.T) {
	t.Parallel()
	b := setupBroker(t)
	b.register(t)
	r := b.request(t, "f")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
	otherPhone, otherCA := makeKey(t, true), makeKey(t, true)
	registration := encoded(t, api.Registration{V: 1, DeviceLabel: "Other phone", TransportKey: string(ssh.MarshalAuthorizedKey(otherPhone.signer.PublicKey())), CAKey: string(ssh.MarshalAuthorizedKey(otherCA.signer.PublicKey()))})
	requireCode(t, b.call(t, otherPhone, "POST", "/v1/phones", registration), 403)
	if _, err := b.store.write.ExecContext(t.Context(), "INSERT INTO setup_windows(id,expires) VALUES ('second',1300)"); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, otherPhone, "POST", "/v1/phones", registration), 200)
	response := b.call(t, otherPhone, "GET", "/v1/approvals", nil)
	requireCode(t, response, 200)
	var queue api.Approvals
	if err := api.Decode(response.Body.Bytes(), &queue); err != nil || len(queue.Approvals) != 0 {
		t.Fatal(err, "other phone received work")
	}
	requireCode(t, b.call(t, otherPhone, "GET", "/v1/approvals/"+r.RequestID, nil), 404)
	valid := b.certificate(t, r, 5)
	decision := encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &valid})
	requireCode(t, b.call(t, otherPhone, "POST", "/v1/approvals/"+r.RequestID+"/result", decision), 404)
	certificate, err := sshcert.ParseText(valid)
	if err != nil {
		t.Fatal(err)
	}
	if err = certificate.SignCert(rand.Reader, otherCA.signer); err != nil {
		t.Fatal(err)
	}
	wrongCA := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(certificate)))
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &wrongCA})), 400)
	otherRequest := b.request(t, "f")
	wrongLeaf := b.certificate(t, otherRequest, 6)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &wrongLeaf})), 400)
	certificate, err = sshcert.ParseText(valid)
	if err != nil {
		t.Fatal(err)
	}
	certificate.Signature.Blob[0] ^= 1
	tampered := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(certificate)))
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &tampered})), 400)
	current, err := b.store.getRequest(t.Context(), r.RequestID)
	if err != nil || current.State != "pending" {
		t.Fatal(err, "invalid result changed request state")
	}
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", decision), 200)
}
func TestHTTPAuthenticationBindsClockTargetAndBody(t *testing.T) {
	t.Parallel()
	b := setupBroker(t)
	for _, scenario := range []string{"stale", "wrong-origin", "wrong-target", "changed-body"} {
		t.Run(scenario, func(t *testing.T) {
			timestamp := uint64(1000)
			origin := b.config.AdvertisedOrigin
			target := "/v1/hosts"
			body := []byte(nil)
			if scenario == "stale" {
				timestamp = 909
			}
			if scenario == "wrong-origin" {
				origin = "https://other.test"
			}
			if scenario == "wrong-target" {
				target = "/v1/approvals"
			}
			if scenario == "changed-body" {
				body = []byte(`{"v":1}`)
			}
			fingerprint := ssh.FingerprintSHA256(b.requester.signer.PublicKey())
			message, err := wire.HTTPAuthMessage(wire.HTTPAuthFields{Audience: origin, Key: fingerprint, Method: "GET", Target: target, TS: timestamp, Body: body})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest("GET", b.config.AdvertisedOrigin+"/v1/hosts", nil)
			request.Header.Set("Authorization", fmt.Sprintf("Roger1 key=\"%s\", ts=\"%d\", sig=\"%s\"", fingerprint, timestamp, base64.StdEncoding.EncodeToString(b.requester.raw(t, message))))
			response := httptest.NewRecorder()
			b.server.ServeHTTP(response, request)
			requireCode(t, response, 401)
		})
	}
}
func TestAuditCannotBeDisabledByLogLevel(t *testing.T) {
	t.Parallel()
	b := setupBroker(t)
	b.server.config.Log.Level = "error"
	var err error
	b.server, err = New(b.server.config, b.server.registry, b.store, &b.logs)
	if err != nil {
		t.Fatal(err)
	}
	b.server.now = b.clock.Load
	b.register(t)
	requireCode(t, b.call(t, b.requester, "GET", "/v1/hosts", nil), 200)
	if !strings.Contains(b.logs.String(), `"event":"phone.registered"`) || !strings.Contains(b.logs.String(), `"event":"catalog.hosts.listed"`) {
		t.Fatal("audit disabled with operational log level")
	}
}
