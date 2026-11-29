// Package apns sends generic approval hints through Apple's HTTP/2 provider API.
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
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"
)

// Notification contains a private device token; never render it in diagnostics.
type Notification struct {
	Token, Environment, Topic, RequestID string
	Expires                              uint64
}

func (Notification) String() string         { return "[APNs notification redacted]" }
func (n Notification) LogValue() slog.Value { return slog.StringValue(n.String()) }

// Outcome is an allowlisted result, never an upstream body, token or transport error.
type Outcome struct {
	Code                         string
	Accepted, Invalid, Retryable bool
}

// Client owns its signing key, cached provider token and reusable HTTP/2 transport.
type Client struct {
	key           *ecdsa.PrivateKey
	teamID, keyID string
	http          *http.Client
	now           func() time.Time
	mu            sync.Mutex
	jwt           string
	issued        time.Time
}

func (*Client) String() string         { return "[APNs client redacted]" }
func (c *Client) LogValue() slog.Value { return slog.StringValue(c.String()) }

var appleID = regexp.MustCompile(`^[A-Z0-9]{10}$`)
var topicPattern = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)

// ValidIDs validates the public Apple account/key identifiers.
func ValidIDs(teamID, keyID string) bool {
	return appleID.MatchString(teamID) && appleID.MatchString(keyID)
}

// ValidToken accepts bounded variable-length hex, without assuming Apple's token size.
func ValidToken(token, environment, topic string) bool {
	if len(token) < 2 || len(token) > 1024 || len(token)%2 != 0 || (environment != "sandbox" && environment != "production") || len(topic) > 255 || !topicPattern.MatchString(topic) {
		return false
	}
	for _, r := range token {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

// New parses the private PKCS#8 .p8 bytes once. Errors never include key contents.
func New(teamID, keyID string, keyPEM []byte) (*Client, error) {
	if !ValidIDs(teamID, keyID) {
		return nil, errors.New("invalid APNs teamId or keyId")
	}
	block, rest := pem.Decode(keyPEM)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid APNs private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	clear(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid APNs private key")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("APNs key must be P-256")
	}
	transport := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxIdleConns: 2, MaxIdleConnsPerHost: 1, IdleConnTimeout: time.Hour, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second}
	return &Client{key: key, teamID: teamID, keyID: keyID, now: time.Now, http: &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *Client) providerToken() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.jwt != "" && now.Sub(c.issued) < 30*time.Minute {
		return c.jwt, nil
	}
	header, _ := json.Marshal(struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}{"ES256", c.keyID})
	claims, _ := json.Marshal(struct {
		Issuer string `json:"iss"`
		Issued int64  `json:"iat"`
	}{c.teamID, now.Unix()})
	message := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(message))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return "", errors.New("APNs authentication unavailable")
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	c.jwt = message + "." + base64.RawURLEncoding.EncodeToString(signature)
	c.issued = now
	return c.jwt, nil
}

// Send performs one bounded attempt. The caller owns backoff and queue lifetime.
func (c *Client) Send(ctx context.Context, n Notification) Outcome {
	if !ValidToken(n.Token, n.Environment, n.Topic) {
		return Outcome{Code: "invalid_registration"}
	}
	token, err := c.providerToken()
	if err != nil {
		return Outcome{Code: "authentication_error"}
	}
	host := "https://api.push.apple.com"
	if n.Environment == "sandbox" {
		host = "https://api.sandbox.push.apple.com"
	}
	payload := struct {
		APS struct {
			Alert struct {
				Title string `json:"title"`
				Body  string `json:"body"`
			} `json:"alert"`
			Sound string `json:"sound"`
			Badge int    `json:"badge"`
		} `json:"aps"`
		Roger struct {
			V         int    `json:"v"`
			RequestID string `json:"requestId"`
		} `json:"roger"`
	}{}
	payload.APS.Alert.Title = "Roger"
	payload.APS.Alert.Body = "An approval is waiting."
	payload.APS.Sound = "default"
	payload.APS.Badge = 1
	payload.Roger.V = 1
	payload.Roger.RequestID = n.RequestID
	body, _ := json.Marshal(payload)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, host+"/3/device/"+n.Token, bytes.NewReader(body))
	if err != nil {
		return Outcome{Code: "invalid_registration"}
	}
	request.Header.Set("authorization", "bearer "+token)
	request.Header.Set("content-type", "application/json")
	request.Header.Set("apns-push-type", "alert")
	request.Header.Set("apns-topic", n.Topic)
	request.Header.Set("apns-expiration", strconv.FormatUint(n.Expires, 10))
	request.Header.Set("apns-collapse-id", "roger-approvals")
	response, err := c.http.Do(request)
	if err != nil {
		return Outcome{Code: "transport_error", Retryable: true}
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(data) > 4096 || response.ProtoMajor != 2 {
		return Outcome{Code: "invalid_response", Retryable: true}
	}
	if response.StatusCode == 200 {
		return Outcome{Code: "accepted", Accepted: true}
	}
	var detail struct {
		Reason    string `json:"reason"`
		Timestamp int64  `json:"timestamp"`
	}
	if json.Unmarshal(data, &detail) == nil {
		if (response.StatusCode == 400 && detail.Reason == "BadDeviceToken") || (response.StatusCode == 410 && detail.Reason == "Unregistered") {
			return Outcome{Code: "invalid_token", Invalid: true}
		}
	}
	if response.StatusCode == 429 || response.StatusCode >= 500 {
		return Outcome{Code: "unavailable", Retryable: true}
	}
	return Outcome{Code: "rejected"}
}

// Close releases reusable upstream connections on broker shutdown.
func (c *Client) Close() { c.http.CloseIdleConnections() }
