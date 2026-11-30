package wire

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
)

// SudoSourceAddress is the only source scope for the local proof connection.
const SudoSourceAddress = "127.0.0.1/32"

var sudoRequestID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var sudoTerminal = regexp.MustCompile(`^[A-Za-z0-9/._-]{0,96}$`)

// SudoIntentFields contains the complete approval context for one PAM attempt.
// Terminal is empty only when the attempt has no terminal. LeafKey is a raw
// Ed25519 public key. The source scope is a constant encoded in every intent.
type SudoIntentFields struct {
	RequestID, Audience, RequesterID string
	CreatedAt, ExpiresAt             uint64
	HostID, Invoker, Terminal        string
	CallbackAccount                  string
	LeafKey                          []byte
}

// SudoIntent holds the canonical bytes and the certificate scope derived from them.
type SudoIntent struct {
	message   []byte
	principal string
	keyID     string
}

// NewSudoIntent validates and encodes the distinct sudo authentication domain.
func NewSudoIntent(f SudoIntentFields) (*SudoIntent, error) {
	if !sudoRequestID.MatchString(f.RequestID) || !identifier(f.RequesterID) || !identifier(f.HostID) ||
		!audience(f.Audience) || f.Audience == "offline" || !sudoTerminal.MatchString(f.Terminal) ||
		f.CreatedAt < CertificateBackdateSeconds || f.ExpiresAt < f.CreatedAt ||
		f.ExpiresAt-f.CreatedAt < 30 || f.ExpiresAt-f.CreatedAt > 300 || len(f.LeafKey) != 32 {
		return nil, ErrInvalid
	}
	if _, err := ParseAccount(f.Invoker); err != nil {
		return nil, err
	}
	if _, err := ParseAccount(f.CallbackAccount); err != nil || f.Invoker == f.CallbackAccount {
		return nil, ErrInvalid
	}
	var e Encoder
	for _, value := range []string{"roger.sudo-intent.v1", f.RequestID, f.Audience, f.RequesterID} {
		if err := e.String([]byte(value)); err != nil {
			return nil, err
		}
	}
	e.Uint64(f.CreatedAt)
	e.Uint64(f.ExpiresAt)
	for _, value := range []string{f.HostID, f.Invoker, f.Terminal, f.CallbackAccount, SudoSourceAddress} {
		if err := e.String([]byte(value)); err != nil {
			return nil, err
		}
	}
	if err := e.String(f.LeafKey); err != nil {
		return nil, err
	}
	message := e.Bytes()
	digest := sha256.Sum256(message)
	return &SudoIntent{
		message: message, principal: f.HostID + ":sudo-auth:" + f.CallbackAccount,
		keyID: "roger:sudo-auth:" + f.RequestID + ":" + hex.EncodeToString(digest[:]),
	}, nil
}

// Message returns the bytes the requester signs and the phone rebuilds.
func (i *SudoIntent) Message() []byte { return append([]byte(nil), i.message...) }

// Principal returns the only SSH principal the phone can issue for this intent.
func (i *SudoIntent) Principal() string { return i.principal }

// KeyID returns the signed certificate identifier binding the full review.
func (i *SudoIntent) KeyID() string { return i.keyID }
