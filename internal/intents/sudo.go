package intents

import (
	"bytes"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/sshcert"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

// Sudo rebuilds the intent from a complete sudo request and the local broker origin.
func Sudo(r api.SudoRequest, audience string) (*wire.SudoIntent, error) {
	key, err := api.ParsePublicKey(r.PublicKey)
	if r.V != 1 || r.Operation != api.SudoOperation || err != nil || key.Type() != ssh.KeyAlgoED25519 {
		return nil, api.ErrInvalid
	}
	var raw struct {
		Algorithm string
		Key       []byte
	}
	if ssh.Unmarshal(key.Marshal(), &raw) != nil {
		return nil, api.ErrInvalid
	}
	return wire.NewSudoIntent(wire.SudoIntentFields{
		RequestID: r.RequestID, Audience: audience, RequesterID: r.RequesterID,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, HostID: r.HostID,
		Invoker: r.Invoker, Terminal: r.Terminal, CallbackAccount: r.CallbackAccount, LeafKey: raw.Key,
	})
}

// VerifySudoCertificate checks the complete request binding and paired CA.
// The callback proof separately checks the operator's locally pinned CA.
func VerifySudoCertificate(text string, r api.SudoRequest, audience, caFingerprint string, now uint64) (*ssh.Certificate, error) {
	intent, err := Sudo(r, audience)
	if err != nil {
		return nil, err
	}
	leaf, err := api.ParsePublicKey(r.PublicKey)
	if err != nil {
		return nil, err
	}
	cert, err := sshcert.ParseSudoText(text)
	if err != nil {
		return nil, err
	}
	if cert.KeyId != intent.KeyID() || cert.ValidPrincipals[0] != intent.Principal() ||
		!bytes.Equal(cert.Key.Marshal(), leaf.Marshal()) || ssh.FingerprintSHA256(cert.SignatureKey) != caFingerprint ||
		cert.ValidBefore != r.ExpiresAt || cert.ValidAfter > now || cert.ValidBefore <= now {
		return nil, sshcert.ErrInvalid
	}
	// The signing clock can lag creation by at most the request skew
	// tolerance. The certificate may be backdated a further 60 seconds.
	if r.CreatedAt > cert.ValidAfter && r.CreatedAt-cert.ValidAfter > 90+wire.CertificateBackdateSeconds {
		return nil, sshcert.ErrInvalid
	}
	return cert, nil
}
