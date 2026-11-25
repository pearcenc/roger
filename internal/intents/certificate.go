// Package intents validates typed API requests before building canonical wire messages.
package intents

import (
	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

// Certificate builds an intent only from a complete bare Ed25519 certificate request.
func Certificate(r api.CertificateRequest, audience string) (*wire.CertificateIntent, error) {
	key, err := api.ParsePublicKey(r.PublicKey)
	if r.V != 1 || err != nil || key.Type() != ssh.KeyAlgoED25519 {
		return nil, api.ErrInvalid
	}
	var raw struct {
		Algorithm string
		Key       []byte
	}
	if ssh.Unmarshal(key.Marshal(), &raw) != nil {
		return nil, api.ErrInvalid
	}
	return wire.NewCertificateIntent(wire.CertificateIntentFields{
		RequestID: r.RequestID, Audience: audience, RequesterID: r.RequesterID,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Reason: r.Reason,
		LeafKey: raw.Key, HostID: r.HostID, Account: r.Account,
		SourceAddresses: r.SourceAddresses, DurationSeconds: r.DurationSeconds,
	})
}
