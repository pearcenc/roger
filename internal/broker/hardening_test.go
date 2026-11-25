package broker

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

func auditEvents(t *testing.T, logs string, event string) []map[string]any {
	t.Helper()
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if line == "" {
			continue
		}
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatal(err, line)
		}
		if fields["event"] == event {
			events = append(events, fields)
		}
	}
	return events
}

func TestRejectionWindows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l rejectionLimiter
		ok, count := l.allow("auth.failed")
		if !ok || count != 0 {
			t.Fatal(ok, count)
		}
		for range 10000 {
			if ok, _ := l.allow("auth.failed"); ok {
				t.Fatal("flood emitted")
			}
		}
		time.Sleep(10*time.Second - time.Nanosecond)
		if ok, _ := l.allow("auth.failed"); ok {
			t.Fatal("window ended early")
		}
		time.Sleep(time.Nanosecond)
		if ok, count := l.allow("auth.failed"); !ok || count != 10001 {
			t.Fatal(ok, count)
		}
		for _, key := range []string{"ratelimit.rejected:a", "ratelimit.rejected:b"} {
			if ok, _ := l.allow(key); !ok {
				t.Fatal("independent requester suppressed")
			}
		}
		for i := range 2000 {
			l.allow(fmt.Sprint(i))
		}
		if len(l.windows) != 1024 {
			t.Fatal("unbounded window table", len(l.windows))
		}
		time.Sleep(10 * time.Second)
		if ok, _ := l.allow("new"); !ok {
			t.Fatal("expired entries not reclaimed")
		}
	})
}

func TestRequiredAuditFamiliesAndCorrelation(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	// Registration retries are idempotent, including the event.
	if got := len(auditEvents(t, b.logs.String(), "phone.registered")); got != 1 {
		t.Fatal(got)
	}
	otherPhone, otherCA := makeKey(t, true), makeKey(t, true)
	registration := api.Registration{V: 1, DeviceLabel: "PRIVATE DEVICE LABEL", TransportKey: string(ssh.MarshalAuthorizedKey(otherPhone.signer.PublicKey())), CAKey: string(ssh.MarshalAuthorizedKey(otherCA.signer.PublicKey()))}
	requireCode(t, b.call(t, otherPhone, "POST", "/v1/phones", encoded(t, registration)), 403)
	if events := auditEvents(t, b.logs.String(), "phone.registration.rejected"); len(events) != 1 || events[0]["approverFingerprint"] != ssh.FingerprintSHA256(otherPhone.signer.PublicKey()) {
		t.Fatal(events)
	}
	for range 10 {
		req := httptest.NewRequest("GET", "https://broker.test/v1/hosts", nil)
		b.server.ServeHTTP(httptest.NewRecorder(), req)
	}
	if got := len(auditEvents(t, b.logs.String(), "auth.failed")); got != 1 {
		t.Fatal(got)
	}
	requireCode(t, b.call(t, b.requester, "GET", "/v1/approvals", nil), 403)
	requireCode(t, b.call(t, b.phone, "GET", "/v1/hosts", nil), 403)
	if got := len(auditEvents(t, b.logs.String(), "authz.denied")); got != 2 {
		t.Fatal(got)
	}
	b.server.config.Limits.PendingPerRequester = 1
	r := b.request(t, "a")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
	other := b.request(t, "b")
	for range 10 {
		resp := b.call(t, b.requester, "POST", "/v1/requests", encoded(t, other))
		requireCode(t, resp, 429)
		if resp.Header().Get("Retry-After") == "" {
			t.Fatal("missing retry bound")
		}
	}
	if got := len(auditEvents(t, b.logs.String(), "ratelimit.rejected")); got != 1 {
		t.Fatal(got)
	}
	target := "/v1/approvals/" + r.RequestID + "/result"
	requireCode(t, b.call(t, b.phone, "POST", target, []byte(`{"v":1}`)), 400)
	invalid := auditEvents(t, b.logs.String(), "request.result.invalid")
	if len(invalid) != 1 || invalid[0]["requestId"] != r.RequestID {
		t.Fatal(invalid)
	}
	cert := b.certificate(t, r, 42)
	requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &cert})), 200)
	for _, event := range []string{"request.created", "ssh.certificate.stored"} {
		events := auditEvents(t, b.logs.String(), event)
		if len(events) != 1 {
			t.Fatal(event, events)
		}
		for key, want := range map[string]string{"requestId": r.RequestID, "requesterId": r.RequesterID, "hostId": r.HostID} {
			if events[0][key] != want {
				t.Fatal(event, key, events)
			}
		}
	}
	code := "user_denied"
	note := "CANARY 秘密\nsecond line"
	requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: &code, DenialReason: &note})), 409)
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, other)), 201)
	b.clock.Store(other.ExpiresAt)
	for range 2 {
		requireCode(t, b.call(t, b.requester, "GET", "/v1/requests/"+other.RequestID, nil), 200)
	}
	if got := len(auditEvents(t, b.logs.String(), "request.expired")); got != 1 {
		t.Fatal(got)
	}
	var last uint64
	for _, event := range auditEventsAll(t, b.logs.String()) {
		for _, key := range []string{"schemaVersion", "processId", "sequence", "timestamp", "brokerId", "event", "outcome"} {
			if event[key] == nil {
				t.Fatal("missing envelope", key)
			}
		}
		seq, err := strconv.ParseUint(event["sequence"].(string), 10, 64)
		if err != nil || seq <= last {
			t.Fatal("sequence", event)
		}
		last = seq
	}
	if strings.Contains(b.logs.String(), "CANARY") || strings.Contains(b.logs.String(), "NEVER LOG") {
		t.Fatal("private text logged")
	}
}
func auditEventsAll(t *testing.T, logs string) []map[string]any {
	t.Helper()
	var result []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e["event"] != nil {
			result = append(result, e)
		}
	}
	return result
}

func TestAuditFieldAllowlistAndBounds(t *testing.T) {
	fields := reflect.TypeFor[auditFields]()
	for i := range fields.NumField() {
		name := strings.ToLower(fields.Field(i).Name)
		for _, forbidden := range []string{"reason", "label", "body", "token", "name", "certificate", "signature"} {
			if strings.Contains(name, forbidden) {
				t.Fatal("unsafe audit field", name)
			}
		}
	}
	b := setupBroker(t)
	b.server.audit(t.Context(), "test.event", "tested", auditFields{RequestID: strings.Repeat("\"\n", 1000)})
	events := auditEvents(t, b.logs.String(), "test.event")
	if len(events) != 1 || len(events[0]["requestId"].(string)) != 256 {
		t.Fatal(events)
	}
}

func TestResultResponsibilityBoundaryAndRejections(t *testing.T) {
	for _, scenario := range []string{"principal-and-source", "wrong-leaf", "wrong-ca", "wrong-id", "expired", "wrong-duration", "host-type", "signature", "six-hours"} {
		t.Run(scenario, func(t *testing.T) {
			b := setupBroker(t)
			b.register(t)
			r := b.request(t, "a")
			switch scenario {
			case "six-hours":
				r.DurationSeconds = wire.MaxCertificateDurationSeconds
			case "expired":
				r.DurationSeconds = wire.MinCertificateDurationSeconds
			}
			if scenario == "six-hours" || scenario == "expired" {
				intent, err := intents.Certificate(r, b.config.AdvertisedOrigin)
				if err != nil {
					t.Fatal(err)
				}
				r.IntentSignature = b.requester.raw(t, intent.Message())
			}
			requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
			text := b.certificate(t, r, 12)
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			cert := pub.(*ssh.Certificate)
			signer := b.ca.signer
			switch scenario {
			case "principal-and-source":
				cert.ValidPrincipals = []string{"other-host:other-account"}
				cert.CriticalOptions["source-address"] = "203.0.113.0/24"
			case "wrong-leaf":
				cert.Key = makeKey(t, false).signer.PublicKey()
			case "wrong-ca":
				signer = makeKey(t, true).signer
			case "wrong-id":
				cert.KeyId = "roger:" + strings.Repeat("b", 32)
			case "expired":
				cert.ValidAfter -= uint64(r.DurationSeconds)
				cert.ValidBefore -= uint64(r.DurationSeconds)
			case "wrong-duration":
				cert.ValidBefore++
			case "host-type":
				cert.CertType = ssh.HostCert
			}
			if err := cert.SignCert(rand.Reader, signer); err != nil {
				t.Fatal(err)
			}
			if scenario == "signature" {
				cert.Signature.Blob[len(cert.Signature.Blob)-1] ^= 1
			}
			text = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
			want := 400
			if scenario == "principal-and-source" || scenario == "six-hours" {
				want = 200
			}
			requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &text})), want)
			state, err := b.store.getRequest(t.Context(), r.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			if want == 400 {
				if state.State != "pending" || len(auditEvents(t, b.logs.String(), "request.result.invalid")) != 1 {
					t.Fatal(state)
				}
			} else if state.State != "issued" {
				t.Fatal(state)
			}
		})
	}
}

func TestDenialNoteBoundariesAndExpiry(t *testing.T) {
	for _, note := range []string{"", " \n\t", strings.Repeat("é", 2048), strings.Repeat("é", 2048) + "a", "line\n非 ASCII\ttext", string([]byte{0xff})} {
		body := encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: ptr("user_denied"), DenialReason: &note})
		// encoding/json replaces invalid UTF-8; test the actual invalid wire bytes too.
		if note == string([]byte{0xff}) {
			body = append([]byte(`{"v":1,"decision":"denied","denialCode":"user_denied","denialReason":"`), 0xff)
			body = append(body, []byte(`"}`)...)
		}
		_, _, err := validDecision(body)
		want := len(note) > 0 && strings.TrimSpace(note) != "" && len(note) <= 4096 && note != string([]byte{0xff})
		if (err == nil) != want {
			t.Fatalf("length=%d valid=%v err=%v", len(note), want, err)
		}
	}
	for _, decision := range []string{"approved", "denied"} {
		b := setupBroker(t)
		b.register(t)
		r := b.request(t, "a")
		requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
		cert := b.certificate(t, r, 9)
		d := api.Decision{V: 1, Decision: decision}
		if decision == "approved" {
			d.Certificate = &cert
		} else {
			d.DenialCode = ptr("user_denied")
			d.DenialReason = ptr("expired review\n拒否")
		}
		b.clock.Store(r.ExpiresAt)
		resp := b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", encoded(t, d))
		requireCode(t, resp, 409)
		if !strings.Contains(resp.Body.String(), `"state":"expired"`) {
			t.Fatal(resp.Body.String())
		}
		var count int
		if err := b.store.read.QueryRow("SELECT count(*) FROM artifacts").Scan(&count); err != nil || count != 0 {
			t.Fatal(err, count)
		}
		stored, err := b.store.getRequest(t.Context(), r.RequestID)
		if err != nil || len(stored.Decision) != 0 {
			t.Fatal(err, stored)
		}
	}
}
func ptr(s string) *string { return &s }

func TestHealthCacheQueryAndRoleBoundaries(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	for _, tc := range []struct {
		key            testKey
		method, target string
		body           []byte
		status         int
	}{
		{b.phone, "GET", "/v1/hosts", nil, 403}, {b.phone, "POST", "/v1/requests", nil, 403},
		{b.requester, "GET", "/v1/phones/me", nil, 403}, {b.requester, "GET", "/v1/approvals", nil, 403},
		{b.requester, "GET", "/v1/enrollments", nil, 403},
		{b.requester, "GET", "/v1/requests/" + strings.Repeat("a", 32) + "?wait=31", nil, 400},
		{b.requester, "GET", "/v1/requests/" + strings.Repeat("a", 32) + "?wait=1&wait=2", nil, 400},
		{b.requester, "GET", "/v1/requests/" + strings.Repeat("a", 32) + "?token=secret", nil, 400},
		{b.requester, "GET", "/not-a-route", nil, 404},
		{b.requester, "GET", "/v1/requests/" + strings.Repeat("a", 32) + "?wait=0;token=secret", nil, 400},
		{b.requester, "GET", "/v1/hosts?token=secret", nil, 400},
		{b.phone, "GET", "/v1/phones/me?Authorization=secret", nil, 400},
	} {
		resp := b.call(t, tc.key, tc.method, tc.target, tc.body)
		requireCode(t, resp, tc.status)
		if resp.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(tc)
		}
	}
	for _, degraded := range []bool{false, true} {
		if degraded {
			b.store.read.Close()
		}
		resp := httptest.NewRecorder()
		b.server.ServeHTTP(resp, httptest.NewRequest("GET", "http://local/healthz", nil))
		requireCode(t, resp, 200)
		want := `{"status":"ok"}`
		if degraded {
			want = `{"status":"degraded"}`
		}
		if strings.TrimSpace(resp.Body.String()) != want {
			t.Fatal(resp.Body.String())
		}
	}
}

func TestLongPollCancelAndDenialDelivery(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	r := b.request(t, "a")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
	ctx, cancel := context.WithCancel(t.Context())
	req := b.signed(t, b.requester, "GET", "/v1/requests/"+r.RequestID+"?wait=30", nil).WithContext(ctx)
	done := make(chan struct{})
	go func() { defer close(done); b.server.ServeHTTP(httptest.NewRecorder(), req) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled long poll stuck")
	}
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- b.call(t, b.requester, "GET", "/v1/requests/"+r.RequestID+"?wait=30", nil) }()
	note := "CANARY\n拒否"
	code := "user_denied"
	body := encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: &code, DenialReason: &note})
	target := "/v1/approvals/" + r.RequestID + "/result"
	requireCode(t, b.call(t, b.phone, "POST", target, body), 200)
	select {
	case resp := <-result:
		var state api.State
		if err := api.Decode(resp.Body.Bytes(), &state); err != nil || state.DenialReason == nil || *state.DenialReason != note {
			t.Fatal(err, state)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("long poll missed decision")
	}
	// All immutable decision permutations conflict; none changes the note.
	for _, d := range []api.Decision{{V: 1, Decision: "denied", DenialCode: &code}, {V: 1, Decision: "denied", DenialCode: &code, DenialReason: ptr(note + "!")}, {V: 1, Decision: "approved", Certificate: ptr(b.certificate(t, r, 7))}} {
		requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, d)), 409)
	}
	requireCode(t, b.call(t, b.phone, "POST", target, body), 200)
	if len(auditEvents(t, b.logs.String(), "request.denied")) != 1 || strings.Contains(b.logs.String(), "CANARY") {
		t.Fatal("denial event leaked or replayed")
	}
}

func TestPendingAndCreationRateBounds(t *testing.T) {
	for _, limit := range []string{"requester", "total", "rate"} {
		t.Run(limit, func(t *testing.T) {
			b := setupBroker(t)
			b.register(t)
			switch limit {
			case "requester":
				b.server.config.Limits.PendingPerRequester = 1
			case "total":
				b.server.config.Limits.PendingTotal = 1
			case "rate":
				b.server.config.Limits.CreatePerMinute = 1
			}
			first := b.request(t, "a")
			requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, first)), 201)
			if limit == "rate" {
				code := "user_denied"
				requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+first.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: &code})), 200)
			}
			second := b.request(t, "b")
			resp := b.call(t, b.requester, "POST", "/v1/requests", encoded(t, second))
			requireCode(t, resp, 429)
			if resp.Header().Get("Retry-After") != "5" {
				t.Fatal(resp.Header())
			}
			requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, first)), 200)
			b.clock.Store(first.ExpiresAt)
			second = b.request(t, "b")
			requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, second)), 201)
		})
	}
}

func TestRequestOwnershipAndProxyHeaders(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	r := b.request(t, "a")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
	other := makeKey(t, false)
	registration := api.RequesterRegistration{V: 1, ID: "other-agent", Label: "Other", PublicKey: string(ssh.MarshalAuthorizedKey(other.signer.PublicKey()))}
	requireCode(t, b.call(t, other, "POST", "/v1/requesters", encoded(t, registration)), 200)
	requireCode(t, b.call(t, b.phone, "POST", "/v1/enrollments/other-agent/result", encoded(t, api.EnrollmentDecision{V: 1, Decision: "approved", Hosts: []string{"test-host"}})), 200)
	req := b.signed(t, other, "GET", "/v1/requests/"+r.RequestID, nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.123")
	req.Header.Set("Forwarded", "for=198.51.100.123")
	req.Header.Set("X-Requester-Id", r.RequesterID)
	resp := httptest.NewRecorder()
	b.server.ServeHTTP(resp, req)
	requireCode(t, resp, 404)
	note := "PRIVATE OWNER NOTE"
	code := "user_denied"
	requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: &code, DenialReason: &note})), 200)
	requireCode(t, b.call(t, other, "GET", "/v1/requests/"+r.RequestID+"?wait=30", nil), 404)
	if strings.Contains(b.logs.String(), note) || strings.Contains(b.logs.String(), "198.51.100.123") || strings.Contains(resp.Body.String(), note) {
		t.Fatal("owner or proxy data leaked")
	}
}

func TestStoreModesMigrationsAndPragmas(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	for _, db := range []*sql.DB{b.store.read, b.store.write} {
		var wal string
		var foreign, version int
		if err := db.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&wal); err != nil || wal != "wal" {
			t.Fatal(err, wal)
		}
		if err := db.QueryRowContext(t.Context(), "PRAGMA foreign_keys").Scan(&foreign); err != nil || foreign != 1 {
			t.Fatal(err, foreign)
		}
		if err := db.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&version); err != nil || version != 7 {
			t.Fatal(err, version)
		}
	}
	for _, tc := range []struct {
		path string
		dir  bool
		mode os.FileMode
	}{{b.config.StateDir, true, 0700}, {filepath.Join(b.config.StateDir, "roger.db"), false, 0600}} {
		info, err := os.Stat(tc.path)
		if err != nil || info.Mode().Perm() != tc.mode {
			t.Fatal(err, info)
		}
	}
	if _, err := b.store.write.ExecContext(t.Context(), `INSERT INTO requests(id,requester_id,host_id,phone_id,body,state,created,expires) VALUES ('bad','bad','bad','missing',X'00','pending',1,2)`); err == nil {
		t.Fatal("foreign key not enforced")
	}
	for _, directory := range []bool{false, true} {
		for _, mode := range []os.FileMode{0640, 0604} {
			path := filepath.Join(t.TempDir(), "unsafe")
			if directory {
				if err := os.Mkdir(path, mode|0100); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(path, nil, mode); err != nil {
					t.Fatal(err)
				}
			}
			// Chmod bypasses the caller's umask without changing the
			// process-global umask while other tests may be running.
			unsafeMode := mode
			if directory {
				unsafeMode |= 0100
			}
			if err := os.Chmod(path, unsafeMode); err != nil {
				t.Fatal(err)
			}
			if err := private(path, directory); err == nil {
				t.Fatal("unsafe path accepted")
			}
		}
	}
}

func TestDenialCodesWithoutNote(t *testing.T) {
	for _, code := range []string{"user_denied", "policy_rejected", "unknown_requester", "invalid_intent", "clock_skew", "unsupported"} {
		t.Run(code, func(t *testing.T) {
			b := setupBroker(t)
			b.register(t)
			r := b.request(t, "a")
			requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
			body := encoded(t, api.Decision{V: 1, Decision: "denied", DenialCode: &code})
			target := "/v1/approvals/" + r.RequestID + "/result"
			requireCode(t, b.call(t, b.phone, "POST", target, body), 200)
			resp := b.call(t, b.requester, "GET", "/v1/requests/"+r.RequestID, nil)
			requireCode(t, resp, 200)
			if strings.Contains(resp.Body.String(), "denialReason") {
				t.Fatal("absent note serialized")
			}
			events := auditEvents(t, b.logs.String(), "request.denied")
			if len(events) != 1 || events[0]["denialCode"] != code {
				t.Fatal(events)
			}
		})
	}
}

func TestResultCommitEmissionOrderAndRollback(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(fmt.Sprint(rollback), func(t *testing.T) {
			b := setupBroker(t)
			b.register(t)
			r := b.request(t, "a")
			requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
			if rollback {
				if _, err := b.store.write.ExecContext(t.Context(), `CREATE TRIGGER refuse_artifact BEFORE INSERT ON artifacts BEGIN SELECT RAISE(ABORT,'PRIVATE STORAGE ERROR'); END`); err != nil {
					t.Fatal(err)
				}
			}
			var attempts atomic.Int32
			server, err := newServer(b.config, b.server.registry, b.store, writerFunc(func(line []byte) (int, error) {
				if bytes.Contains(line, []byte(`"event":"ssh.certificate.stored"`)) {
					stored, err := b.store.getRequest(t.Context(), r.RequestID)
					if err != nil || stored.State != "issued" || !stored.Certificate.Valid {
						t.Error("event before commit", err)
					}
					attempts.Add(1)
				}
				return len(line), nil
			}), io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			server.now = b.clock.Load
			b.server = server
			cert := b.certificate(t, r, 42)
			resp := b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &cert}))
			if rollback {
				requireCode(t, resp, 500)
				if attempts.Load() != 0 {
					t.Fatal("rollback emitted success")
				}
				stored, err := b.store.getRequest(t.Context(), r.RequestID)
				if err != nil || stored.State != "pending" || stored.Certificate.Valid {
					t.Fatal(err, stored)
				}
			} else {
				requireCode(t, resp, 200)
				if attempts.Load() != 1 {
					t.Fatal("response before emission attempt")
				}
			}
			if strings.Contains(resp.Body.String(), "PRIVATE STORAGE ERROR") {
				t.Fatal("raw error leaked")
			}
		})
	}
}

func TestAuthenticationSkewAndDuplicateHeader(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	var changesBefore, changesAfter int
	if err := b.store.write.QueryRowContext(t.Context(), "SELECT total_changes()").Scan(&changesBefore); err != nil {
		t.Fatal(err)
	}
	for _, delta := range []int64{-91, -90, 0, 90, 91} {
		b.clock.Store(uint64(1000 + delta))
		req := b.signed(t, b.requester, "GET", "/v1/hosts", nil)
		b.clock.Store(1000)
		resp := httptest.NewRecorder()
		b.server.ServeHTTP(resp, req)
		want := 200
		if delta < -90 || delta > 90 {
			want = 401
		}
		requireCode(t, resp, want)
	}
	req := b.signed(t, b.requester, "GET", "/v1/hosts", nil)
	req.Header.Add("Authorization", req.Header.Get("Authorization"))
	resp := httptest.NewRecorder()
	b.server.ServeHTTP(resp, req)
	requireCode(t, resp, 401)
	if err := b.store.write.QueryRowContext(t.Context(), "SELECT total_changes()").Scan(&changesAfter); err != nil || changesAfter != changesBefore {
		t.Fatal("authentication wrote state", err)
	}
}

func TestLongPollDeadlineAndWaiterCleanup(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	r := b.request(t, "a")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
	start := time.Now()
	resp := b.call(t, b.requester, "GET", "/v1/requests/"+r.RequestID+"?wait=1", nil)
	elapsed := time.Since(start)
	requireCode(t, resp, 200)
	if elapsed < time.Second || elapsed > 3*time.Second {
		t.Fatal("long poll bound", elapsed)
	}
	b.server.waitMu.Lock()
	defer b.server.waitMu.Unlock()
	if len(b.server.waiters) != 0 {
		t.Fatal("waiter retained")
	}
}

func TestCreationValidationMatrix(t *testing.T) {
	for _, scenario := range []string{"requester", "expired", "future", "old", "lifetime", "host", "account", "source", "leaf", "signature", "duration-under-limit", "duration-over-limit", "duration-tampered", "account-restriction", "unrouted"} {
		t.Run(scenario, func(t *testing.T) {
			b := setupBroker(t)
			b.register(t)
			r := b.request(t, "a")
			want := 400
			switch scenario {
			case "requester":
				r.RequesterID = "other"
			case "expired":
				r.ExpiresAt = 1000
			case "future":
				r.CreatedAt = 1091
				r.ExpiresAt = 1391
			case "old":
				r.CreatedAt = 909
				r.ExpiresAt = 1209
			case "lifetime":
				r.ExpiresAt = 1301
			case "host":
				r.HostID = "other"
				want = 403
			case "account":
				r.Account = "bad account"
			case "duration-under-limit":
				r.DurationSeconds = wire.MinCertificateDurationSeconds - 1
			case "duration-over-limit":
				r.DurationSeconds = wire.MaxCertificateDurationSeconds + 1
			case "duration-tampered":
				r.DurationSeconds++
			case "source":
				r.SourceAddresses = []string{"192.0.2.9/24"}
			case "leaf":
				r.PublicKey = string(ssh.MarshalAuthorizedKey(b.ca.signer.PublicKey()))
			case "signature":
				r.IntentSignature[0] ^= 1
			case "account-restriction":
				h := b.server.registry.Hosts[r.HostID]
				h.Accounts = &[]string{}
				b.server.registry.Hosts[r.HostID] = h
				want = 403
			case "unrouted":
				h := b.server.registry.Hosts[r.HostID]
				h.CAFingerprint = ssh.FingerprintSHA256(makeKey(t, true).signer.PublicKey())
				b.server.registry.Hosts[r.HostID] = h
				want = 403
			}
			if scenario != "signature" && scenario != "duration-tampered" {
				if intent, err := intents.Certificate(r, b.config.AdvertisedOrigin); err == nil {
					r.IntentSignature = b.requester.raw(t, intent.Message())
				}
			}
			requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), want)
			var count int
			if err := b.store.read.QueryRowContext(t.Context(), "SELECT count(*) FROM requests").Scan(&count); err != nil || count != 0 {
				t.Fatal("invalid creation stored", err, count)
			}
		})
	}
}

func TestBrokerArchitectureBoundary(t *testing.T) {
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range file.Imports {
			value, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if value == "os/exec" || value == "crypto/hpke" || value == "crypto/ecdh" || strings.Contains(value, "internal/sealed") {
				t.Fatal("broker capability", path, value)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch selector.Sel.Name {
			case "SignCert", "NewSignerFromKey", "Dial", "DialContext", "NewRequest", "NewRequestWithContext":
				t.Error("broker privileged/outbound call", path, selector.Sel.Name)
			}
			return true
		})
	}
}

func TestProtocolErrorCodes(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	r := b.request(t, "a")
	requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
	r.V = 2
	code := "user_denied"
	registration := api.Registration{V: 2, TransportKey: string(ssh.MarshalAuthorizedKey(b.phone.signer.PublicKey())), CAKey: string(ssh.MarshalAuthorizedKey(b.ca.signer.PublicKey()))}
	for _, tc := range []struct {
		key            testKey
		method, target string
		body           []byte
		status         int
		code           string
	}{
		{b.requester, "POST", "/v1/requests", encoded(t, r), 400, "unsupported_version"},
		{b.phone, "POST", "/v1/approvals/" + r.RequestID + "/result", encoded(t, api.Decision{V: 2, Decision: "denied", DenialCode: &code}), 400, "unsupported_version"},
		{b.phone, "POST", "/v1/phones", encoded(t, registration), 400, "unsupported_version"},
		{b.requester, "POST", "/v1/requesters", encoded(t, api.RequesterRegistration{V: 2, ID: "new-agent", Label: "New", PublicKey: string(ssh.MarshalAuthorizedKey(b.requester.signer.PublicKey()))}), 400, "unsupported_version"},
		{b.phone, "POST", "/v1/enrollments/test-agent/result", encoded(t, api.EnrollmentDecision{V: 2, Decision: "approved", Hosts: []string{"test-host"}}), 400, "unsupported_version"},
		{b.phone, "PUT", "/v1/phones/me/push-token", []byte(`{"v":2,"token":"PRIVATE CANARY"}`), 400, "unsupported_version"},
		{b.phone, "POST", "/v1/approvals/" + r.RequestID + "/result", []byte(`{"v":1,"unexpected":"PRIVATE CANARY"}`), 400, "unknown_field"},
		{b.phone, "POST", "/v1/approvals/" + r.RequestID + "/result", []byte(`{"v":1,"v":2}`), 400, "bad_request"},
		{b.requester, "POST", "/v1/requests", []byte(strings.Repeat("x", 65537)), 413, "payload_too_large"},
	} {
		var resp *httptest.ResponseRecorder
		if len(tc.body) > 65536 {
			resp = httptest.NewRecorder()
			b.server.ServeHTTP(resp, httptest.NewRequest(tc.method, b.config.AdvertisedOrigin+tc.target, bytes.NewReader(tc.body)))
		} else {
			resp = b.call(t, tc.key, tc.method, tc.target, tc.body)
		}
		requireCode(t, resp, tc.status)
		var problem api.Error
		if err := api.Decode(resp.Body.Bytes(), &problem); err != nil || problem.Error.Code != tc.code || problem.Error.Message != tc.code {
			t.Fatal(err, resp.Body.String())
		}
		if resp.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cached error")
		}
	}
	if strings.Contains(b.logs.String(), "PRIVATE CANARY") {
		t.Fatal("error body leaked")
	}
}

func TestAuthenticationChecksKeyBeforeClock(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	calls := 0
	b.server.now = func() uint64 { calls++; return b.clock.Load() }
	unknown := makeKey(t, false)
	requireCode(t, b.call(t, unknown, "GET", "/v1/hosts", nil), 401)
	if calls != 0 {
		t.Fatal("clock checked before key enrollment")
	}
	requireCode(t, b.call(t, b.requester, "GET", "/v1/hosts", nil), 200)
	if calls != 1 {
		t.Fatal("known key did not check clock")
	}
}
