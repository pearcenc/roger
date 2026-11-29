package apns

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testClient(t *testing.T) (*Client, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New("TEAM123456", "KEY1234567", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c, key
}
func TestProviderTokenSignatureAndReuse(t *testing.T) {
	c, key := testClient(t)
	clock := time.Unix(1800000000, 0)
	c.now = func() time.Time { return clock }
	first, err := c.providerToken()
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(first, ".")
	if len(parts) != 3 {
		t.Fatal("malformed provider token")
	}
	var header struct{ Alg, KID string }
	var claims struct {
		Iss string
		IAT int64
	}
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	p, _ := base64.RawURLEncoding.DecodeString(parts[1])
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if json.Unmarshal(h, &header) != nil || json.Unmarshal(p, &claims) != nil || header.Alg != "ES256" || header.KID != "KEY1234567" || claims.Iss != "TEAM123456" || claims.IAT != clock.Unix() || len(sig) != 64 {
		t.Fatal("incorrect provider-token fields")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&key.PublicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("invalid ES256 signature")
	}
	clock = clock.Add(29 * time.Minute)
	again, err := c.providerToken()
	if err != nil || again != first {
		t.Fatal("provider token refreshed too early")
	}
	clock = clock.Add(time.Minute)
	refreshed, err := c.providerToken()
	if err != nil || refreshed == first {
		t.Fatal("provider token not refreshed at 30 minutes")
	}
}

// Rewrites only the local test destination; production destinations are fixed.
type localTransport struct {
	http.RoundTripper
	target string
}

func (tr localTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	u := *r.URL
	clone.URL = &u
	clone.URL.Scheme = "https"
	clone.URL.Host = tr.target
	return tr.RoundTripper.RoundTrip(clone)
}
func TestHTTP2NotificationAndOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   Outcome
	}{
		{"accepted", 200, "", Outcome{Code: "accepted", Accepted: true}},
		{"bad token", 400, `{"reason":"BadDeviceToken"}`, Outcome{Code: "invalid_token", Invalid: true}},
		{"unregistered", 410, `{"reason":"Unregistered","timestamp":1}`, Outcome{Code: "invalid_token", Invalid: true}},
		{"transient", 503, `{"reason":"CANARY PRIVATE UPSTREAM BODY"}`, Outcome{Code: "unavailable", Retryable: true}},
		{"rate limited", 429, `{"reason":"TooManyRequests"}`, Outcome{Code: "unavailable", Retryable: true}},
		{"auth", 403, `{"reason":"CANARY PRIVATE UPSTREAM BODY"}`, Outcome{Code: "rejected"}},
		{"malformed", 400, `not json`, Outcome{Code: "rejected"}},
		{"oversized", 500, strings.Repeat("x", 4097), Outcome{Code: "invalid_response", Retryable: true}},
		{"redirect", 302, "", Outcome{Code: "rejected"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := testClient(t)
			calls := 0
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.ProtoMajor != 2 || r.Method != "POST" || r.URL.Path != "/3/device/abcdef012345" {
					t.Error("wrong HTTP/2 request")
				}
				if r.Header.Get("apns-topic") != "com.example.roger" || r.Header.Get("apns-push-type") != "alert" || r.Header.Get("apns-expiration") != "1800000300" || r.Header.Get("apns-collapse-id") != "roger-approvals" || !strings.HasPrefix(r.Header.Get("authorization"), "bearer ") {
					t.Error("incorrect APNs headers")
				}
				data, err := io.ReadAll(r.Body)
				expected := `{"aps":{"alert":{"title":"Roger","body":"An approval is waiting."},"sound":"default","badge":1},"roger":{"v":1,"requestId":"0123456789abcdef0123456789abcdef"}}`
				if err != nil || string(data) != expected {
					t.Error("payload is not the exact generic hint")
				}
				if tc.status == 302 {
					w.Header().Set("Location", "https://forbidden.example/device-token-leak")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			c.http.Transport = localTransport{server.Client().Transport, strings.TrimPrefix(server.URL, "https://")}
			got := c.Send(t.Context(), Notification{Token: "abcdef012345", Environment: "sandbox", Topic: "com.example.roger", RequestID: "0123456789abcdef0123456789abcdef", Expires: 1800000300})
			if got != tc.want || calls != 1 {
				t.Fatal(got, tc.want, calls)
			}
		})
	}
}
func TestFixedEnvironmentHostsAndRedaction(t *testing.T) {
	c, _ := testClient(t)
	token := "abcdef012345"
	for _, env := range []string{"sandbox", "production"} {
		c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			expected := "api.push.apple.com"
			if env == "sandbox" {
				expected = "api.sandbox.push.apple.com"
			}
			if r.URL.Host != expected || r.URL.Scheme != "https" {
				t.Error("wrong APNs environment")
			}
			return nil, fmt.Errorf("CANARY %s %s", token, r.Header.Get("authorization"))
		})
		result := c.Send(t.Context(), Notification{Token: token, Environment: env, Topic: "com.example.roger"})
		if result.Code != "transport_error" || !result.Retryable || strings.Contains(fmt.Sprint(result), token) {
			t.Fatal("transport error leaked")
		}
	}
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	logger.Info("test", "client", c, "notification", Notification{Token: token})
	if strings.Contains(output.String(), token) || strings.Contains(fmt.Sprintf("%v", c), "KEY1234567") {
		t.Fatal("secret diagnostics not redacted")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestRejectPrivateKeysAndRegistration(t *testing.T) {
	for _, key := range [][]byte{nil, []byte("CANARY PRIVATE KEY"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("CANARY PRIVATE KEY")})} {
		if _, err := New("TEAM123456", "KEY1234567", key); err == nil || strings.Contains(err.Error(), "CANARY") {
			t.Fatal("invalid key accepted or disclosed")
		}
	}
	c, _ := testClient(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c.http.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) { return nil, r.Context().Err() })
	if got := c.Send(ctx, Notification{Token: "ab", Environment: "production", Topic: "com.example"}); got.Code != "transport_error" {
		t.Fatal(got)
	}
	for _, token := range []string{"", "a", "zz", "ab/ef", strings.Repeat("a", 1026)} {
		if ValidToken(token, "sandbox", "com.example") {
			t.Fatal("accepted malformed token")
		}
	}
	if ValidToken("ab", "development", "com.example") || ValidToken("ab", "sandbox", "com.example\r\nX:canary") {
		t.Fatal("invalid environment/topic")
	}
	// Ensure TLS/HTTP2 and redirect safety are explicitly configured.
	original, _ := testClient(t)
	tr := original.http.Transport.(*http.Transport)
	if !tr.ForceAttemptHTTP2 || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 || original.http.Timeout == 0 || original.http.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("unsafe APNs transport")
	}
}
func FuzzPushRegistration(f *testing.F) {
	f.Add("ab12", "sandbox", "com.example.roger")
	f.Fuzz(func(t *testing.T, token, env, topic string) {
		if len(token) > 2048 || len(topic) > 1024 {
			return
		}
		if ValidToken(token, env, topic) && (len(token)%2 != 0 || len(token) == 0 || strings.ContainsAny(topic, "\r\n/")) {
			t.Fatal("unsafe registration")
		}
	})
}
