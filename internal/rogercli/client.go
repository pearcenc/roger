package rogercli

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

type brokerClient struct {
	origin string
	signer ssh.Signer
	client *http.Client
}
type brokerError struct {
	status      int
	code, state string
}

func (e *brokerError) Error() string { return "broker: " + e.code }
func newBrokerClient(c config) (*brokerClient, error) {
	u, err := url.Parse(c.BrokerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("brokerUrl must be an HTTPS origin")
	}
	body, err := readFile(c.IdentityFile, true)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(body)
	if err != nil || signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("identity must be Ed25519")
	}
	return &brokerClient{origin: c.BrokerURL, signer: signer, client: &http.Client{Timeout: 35 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *brokerClient) call(ctx context.Context, method, target string, body []byte, dst any) error {
	timestamp := uint64(time.Now().Unix())
	fingerprint := ssh.FingerprintSHA256(c.signer.PublicKey())
	message, err := wire.HTTPAuthMessage(wire.HTTPAuthFields{Audience: c.origin, Key: fingerprint, Method: method, Target: target, TS: timestamp, Body: body})
	if err != nil {
		return err
	}
	signature, err := c.signer.Sign(rand.Reader, message)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, method, c.origin+target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", fmt.Sprintf("Roger1 key=\"%s\", ts=\"%d\", sig=\"%s\"", fingerprint, timestamp, base64.StdEncoding.EncodeToString(signature.Blob)))
	if len(body) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.client.Do(request)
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
			return &brokerError{status: response.StatusCode, code: "invalid_response"}
		}
		return &brokerError{status: response.StatusCode, code: failure.Error.Code, state: failure.Error.State}
	}
	if err = api.Decode(data, dst); err != nil {
		return errors.New("invalid broker response")
	}
	return nil
}
