package rogercli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"

	"github.com/joshpearce/roger/internal/requester"
	"golang.org/x/crypto/ssh"
)

type brokerClient struct {
	origin string
	signer ssh.Signer
	client *http.Client
}
type brokerError = requester.BrokerError

func validateBrokerOrigin(origin string) error {
	return requester.ValidateOrigin(origin)
}

func newBrokerClient(c config) (*brokerClient, error) {
	if err := validateBrokerOrigin(c.BrokerURL); err != nil {
		return nil, err
	}
	body, err := readFile(c.IdentityFile, true)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("missing identity: run roger identity init: %w", err)
		}
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(body)
	if err != nil || signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("identity must be Ed25519")
	}
	return &brokerClient{origin: c.BrokerURL, signer: signer, client: requester.NewHTTPClient()}, nil
}
func (c *brokerClient) call(ctx context.Context, method, target string, body []byte, dst any) error {
	return requester.Call(ctx, c.client, c.origin, c.signer, method, target, body, dst)
}
