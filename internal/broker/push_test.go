package broker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/apns"
	"golang.org/x/crypto/ssh"
)

type fakePush struct {
	calls []apns.Notification
	send  func(context.Context, apns.Notification) apns.Outcome
}

func (f *fakePush) Send(ctx context.Context, n apns.Notification) apns.Outcome {
	f.calls = append(f.calls, n)
	if f.send != nil {
		return f.send(ctx, n)
	}
	return apns.Outcome{Code: "accepted", Accepted: true}
}
func pushBody(t *testing.T, token string) []byte {
	t.Helper()
	return encoded(t, pushRegistration{V: 1, Token: token, Environment: "sandbox", Topic: "com.example.roger"})
}
func setupPush(t *testing.T) (*testBroker, *fakePush, api.CertificateRequest) {
	t.Helper()
	b := setupBroker(t)
	b.register(t)
	fake := &fakePush{}
	b.server.pushSender = fake
	requireCode(t, b.call(t, b.phone, "PUT", "/v1/phones/me/push-token", pushBody(t, "abcdef123456")), 200)
	r := b.request(t, "a")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
	return b, fake, r
}
func TestPushTokenRegistrationAndPrivacy(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	var me api.Phone
	response := b.call(t, b.phone, "GET", "/v1/phones/me", nil)
	if err := json.Unmarshal(response.Body.Bytes(), &me); err != nil || me.PushConfigured == nil || *me.PushConfigured {
		t.Fatal("disabled broker not reported", err)
	}
	for _, token := range []string{"abcdef123456", "1234567890AB"} {
		requireCode(t, b.call(t, b.phone, "PUT", "/v1/phones/me/push-token", pushBody(t, token)), 200)
		var stored string
		if err := b.store.read.QueryRowContext(t.Context(), "SELECT token FROM push_tokens").Scan(&stored); err != nil || stored != strings.ToLower(token) {
			t.Fatal("token not replaced", err)
		}
		if strings.Contains(b.logs.String(), token) {
			t.Fatal("token leaked")
		}
	}
	restartBroker(t, b)
	var count int
	if err := b.store.read.QueryRowContext(t.Context(), "SELECT count(*) FROM push_tokens").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	requireCode(t, b.call(t, b.requester, "PUT", "/v1/phones/me/push-token", pushBody(t, "ab")), 403)
	for _, body := range [][]byte{pushBody(t, ""), pushBody(t, "not-hex"), []byte(`{"v":1,"token":"ab","environment":"development","topic":"com.example"}`), []byte(`{"v":1,"token":"ab","environment":"sandbox","topic":"com.example","extra":true}`)} {
		requireCode(t, b.call(t, b.phone, "PUT", "/v1/phones/me/push-token", body), 400)
	}
	id := ssh.FingerprintSHA256(b.phone.signer.PublicKey())
	if _, _, err := b.store.revokePhone(t.Context(), id, b.clock.Load()); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, b.phone, "PUT", "/v1/phones/me/push-token", pushBody(t, "ab")), 401)
}
func TestPushScheduledOnlyAfterCommitAndCollapsedDurably(t *testing.T) {
	b, fake, r := setupPush(t)
	if len(b.server.pushQueue) != 1 || len(fake.calls) != 0 {
		t.Fatal("push sent in handler instead of scheduled after commit")
	}
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 200)
	if len(b.server.pushQueue) != 1 {
		t.Fatal("idempotent retry scheduled another push")
	}
	fake.send = func(ctx context.Context, n apns.Notification) apns.Outcome {
		stored, err := b.store.getRequest(ctx, n.RequestID)
		if err != nil || stored.State != "pending" {
			t.Error("push preceded request commit")
		}
		return apns.Outcome{Code: "accepted", Accepted: true}
	}
	b.server.sendPush(t.Context(), <-b.server.pushQueue)
	if len(fake.calls) != 1 || fake.calls[0].RequestID != r.RequestID || fake.calls[0].Expires != r.ExpiresAt {
		t.Fatal("wrong scheduled push")
	}
	restartBroker(t, b)
	next := b.request(t, "b")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, next)), 201)
	b.server.sendPush(t.Context(), <-b.server.pushQueue)
	if len(fake.calls) != 1 {
		t.Fatal("collapse window lost on restart")
	}
	b.clock.Add(5)
	b.server.sendPush(t.Context(), next.RequestID)
	if len(fake.calls) != 2 {
		t.Fatal("new push suppressed after collapse window")
	}
	// A failed request insert cannot schedule a push.
	if _, err := b.store.write.ExecContext(t.Context(), `CREATE TRIGGER refuse_request BEFORE INSERT ON requests BEGIN SELECT RAISE(ABORT,'simulated storage failure'); END`); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, b.request(t, "c"))), 500)
	if len(b.server.pushQueue) != 0 {
		t.Fatal("rolled-back work scheduled a push")
	}
}
func TestPushRetryBoundsAndDeadline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		expire bool
		want   int
	}{{"three attempts", false, 3}, {"deadline", true, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b, fake, r := setupPush(t)
				start := time.Now()
				fake.send = func(context.Context, apns.Notification) apns.Outcome {
					if tc.expire {
						b.clock.Store(r.ExpiresAt)
					}
					return apns.Outcome{Code: "unavailable", Retryable: true}
				}
				b.server.sendPush(t.Context(), r.RequestID)
				if len(fake.calls) != tc.want {
					t.Fatal(len(fake.calls), tc.want)
				}
				if !tc.expire && time.Since(start) != 3*time.Second {
					t.Fatal("backoff was not 1s then 2s")
				}
				stored, err := b.store.getRequest(t.Context(), r.RequestID)
				if err != nil || stored.State != "pending" {
					t.Fatal("push failure changed the approval state", err)
				}
				requireCode(t, b.call(t, b.phone, "GET", "/v1/approvals", nil), 200)
			})
		})
	}
}
func TestPushInvalidationDoesNotClobberReplacement(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(fmt.Sprint(replace), func(t *testing.T) {
			b, fake, r := setupPush(t)
			fake.send = func(context.Context, apns.Notification) apns.Outcome {
				if replace {
					requireCode(t, b.call(t, b.phone, "PUT", "/v1/phones/me/push-token", pushBody(t, "eeee123456")), 200)
				}
				return apns.Outcome{Code: "invalid_token", Invalid: true}
			}
			b.server.sendPush(t.Context(), r.RequestID)
			var valid bool
			if err := b.store.read.QueryRowContext(t.Context(), "SELECT valid FROM push_tokens").Scan(&valid); err != nil || valid != replace {
				t.Fatal(valid, err)
			}
			if strings.Contains(b.logs.String(), "abcdef123456") {
				t.Fatal("token logged")
			}
		})
	}
}
func TestPushStopsForRevocationDecisionOrTokenReplacement(t *testing.T) {
	for _, action := range []string{"revoke", "deny", "replace"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b, fake, r := setupPush(t)
				fake.send = func(context.Context, apns.Notification) apns.Outcome {
					switch action {
					case "revoke":
						if _, _, err := b.store.revokePhone(t.Context(), ssh.FingerprintSHA256(b.phone.signer.PublicKey()), b.clock.Load()); err != nil {
							t.Fatal(err)
						}
					case "deny":
						code := "user_denied"
						note := "CANARY PRIVATE NOTE"
						requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: &code, DenialReason: &note})), 200)
					case "replace":
						requireCode(t, b.call(t, b.phone, "PUT", "/v1/phones/me/push-token", pushBody(t, "eeee123456")), 200)
					}
					return apns.Outcome{Code: "unavailable", Retryable: true}
				}
				b.server.sendPush(t.Context(), r.RequestID)
				if len(fake.calls) != 1 {
					t.Fatal("retry sent obsolete work")
				}
				if strings.Contains(b.logs.String(), "CANARY") || strings.Contains(b.logs.String(), r.Reason) {
					t.Fatal("sensitive approval content leaked")
				}
			})
		})
	}
}
func TestPushWorkerCancellation(t *testing.T) {
	b, fake, r := setupPush(t)
	ctx, cancel := context.WithCancel(t.Context())
	started := make(chan struct{})
	finished := make(chan struct{})
	fake.send = func(ctx context.Context, n apns.Notification) apns.Outcome {
		close(started)
		<-ctx.Done()
		return apns.Outcome{Code: "cancelled"}
	}
	go func() { defer close(finished); b.server.runPushes(ctx) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not start")
	}
	cancel()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not stop")
	}
	stored, err := b.store.getRequest(t.Context(), r.RequestID)
	if err != nil || stored.State != "pending" {
		t.Fatal("shutdown damaged approval", err)
	}
}
func TestAPNsStartupPrivateKeyAndReadOnce(t *testing.T) {
	b := setupBroker(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(b.config.StateDir), "AuthKey.p8")
	if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	b.config.APNS.Enabled = true
	b.config.APNS.TeamID = "TEAM123456"
	b.config.APNS.KeyID = "KEY1234567"
	b.config.APNS.KeyFile = path
	configPath := filepath.Join(filepath.Dir(path), "broker.json")
	if err = os.WriteFile(configPath, encoded(t, b.config), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var out, diagnostic bytes.Buffer
	if code := Run(t.Context(), []string{"config", "validate", "--config", configPath}, &out, &diagnostic); code != 0 || out.Len() != 0 {
		t.Fatal(code, &diagnostic)
	}
	s, err := New(config, b.server.registry, b.store, &b.logs)
	if err != nil {
		t.Fatal(err)
	}
	provider := s.pushSender.(*apns.Client)
	defer provider.Close()
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s.now = b.clock.Load
	b.server = s
	b.register(t)
	response := b.call(t, b.phone, "GET", "/v1/phones/me", nil)
	var me api.Phone
	if err = json.Unmarshal(response.Body.Bytes(), &me); err != nil || me.PushConfigured == nil || !*me.PushConfigured {
		t.Fatal("configured broker not reported", err)
	}
	// New startup refuses the removed key, while the already-started client keeps it in memory.
	if _, err = New(config, b.server.registry, b.store, &b.logs); err == nil {
		t.Fatal("missing key accepted")
	}
	if err = os.WriteFile(path, []byte("CANARY PRIVATE KEY"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = New(config, b.server.registry, b.store, &b.logs); err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Fatal("unsafe key accepted/disclosed")
	}
	if strings.Contains(b.logs.String(), "CANARY") {
		t.Fatal("key logged")
	}
	// Redacting registration types must protect both fmt and slog rendering.
	s.logger.Info("redaction test", "registration", pushRegistration{Token: "CANARY PRIVATE TOKEN"})
	if strings.Contains(b.logs.String(), "CANARY PRIVATE TOKEN") {
		t.Fatal("token leaked through slog")
	}
	if strings.Contains(fmt.Sprint(pushRegistration{Token: "canary"}), "canary") {
		t.Fatal("token not redacted")
	}
}

func TestForegroundApprovalsNeverRequirePushSetup(t *testing.T) {
	for _, mode := range []string{"disabled", "no token", "rejected"} {
		t.Run(mode, func(t *testing.T) {
			b := setupBroker(t)
			b.register(t)
			fake := &fakePush{send: func(context.Context, apns.Notification) apns.Outcome { return apns.Outcome{Code: "rejected"} }}
			if mode != "disabled" {
				b.server.pushSender = fake
			}
			if mode == "rejected" {
				requireCode(t, b.call(t, b.phone, "PUT", "/v1/phones/me/push-token", pushBody(t, "ab12")), 200)
			}
			request := b.request(t, "f")
			requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, request)), 201)
			if mode != "disabled" {
				b.server.sendPush(t.Context(), <-b.server.pushQueue)
			}
			response := b.call(t, b.phone, "GET", "/v1/approvals", nil)
			requireCode(t, response, 200)
			var queue api.Approvals
			if err := json.Unmarshal(response.Body.Bytes(), &queue); err != nil || len(queue.Approvals) != 1 || queue.Approvals[0].RequestID != request.RequestID {
				t.Fatal("push setup hid pending work", err)
			}
		})
	}
}
