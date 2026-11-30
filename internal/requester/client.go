// Package requester implements the signed requester transport shared by Roger clients.
package requester

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

// BrokerError records a structured HTTP failure.
type BrokerError struct {
	Status      int
	Code, State string
}

func (e *BrokerError) Error() string { return "broker: " + e.Code }

// ValidateOrigin requires a bare HTTPS origin for signing and transport.
func ValidateOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("brokerUrl must be an HTTPS origin")
	}
	return nil
}

// NewHTTPClient disables redirect following so a signed request stays at its origin.
func NewHTTPClient() *http.Client {
	return &http.Client{Timeout: 35 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// Call signs one request and decodes a bounded response.
func Call(ctx context.Context, client *http.Client, origin string, signer ssh.Signer, method, target string, body []byte, dst any) error {
	timestamp := uint64(time.Now().Unix())
	fingerprint := ssh.FingerprintSHA256(signer.PublicKey())
	message, err := wire.HTTPAuthMessage(wire.HTTPAuthFields{Audience: origin, Key: fingerprint, Method: method, Target: target, TS: timestamp, Body: body})
	if err != nil {
		return err
	}
	signature, err := signer.Sign(rand.Reader, message)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, method, origin+target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", fmt.Sprintf("Roger1 key=\"%s\", ts=\"%d\", sig=\"%s\"", fingerprint, timestamp, base64.StdEncoding.EncodeToString(signature.Blob)))
	if len(body) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("broker network failure")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(data) > 65536 {
		return errors.New("invalid broker response")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var failure api.Error
		if api.Decode(data, &failure) != nil {
			return &BrokerError{Status: response.StatusCode, Code: "invalid_response"}
		}
		return &BrokerError{Status: response.StatusCode, Code: failure.Error.Code, State: failure.Error.State}
	}
	if err = api.Decode(data, dst); err != nil {
		return errors.New("invalid broker response")
	}
	return nil
}
