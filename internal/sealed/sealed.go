// Package sealed implements PRO-050 single-shot base-mode HPKE. A sealed result
// does not authenticate its sender. This package neither reads vaults nor
// authorizes requests; callers must validate opened plaintext before using it.
package sealed

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"

	"github.com/joshpearce/roger/internal/wire"
)

const (
	MaxPlaintext = 32 * 1024
	Overhead     = 32 + 16
)

// ErrInvalid deliberately carries no input, plaintext or underlying error.
var ErrInvalid = errors.New("invalid sealed result")

// Seal uses a fresh encapsulation, empty AAD and the request's canonical info.
// The request must already have passed signature, policy and clock checks.
func Seal(plaintext []byte, request wire.SecretIntentFields) ([]byte, error) {
	intent, err := wire.NewSecretIntent(request)
	if err != nil {
		return nil, ErrInvalid
	}
	return seal(plaintext, request.RecipientKey, intent.SealingInfo())
}

// SealAWS uses the isolated AWS credential-release context.
func SealAWS(plaintext []byte, request wire.AWSIntentFields) ([]byte, error) {
	intent, err := wire.NewAWSIntent(request)
	if err != nil {
		return nil, ErrInvalid
	}
	return seal(plaintext, request.RecipientKey, intent.SealingInfo())
}

func seal(plaintext, recipientKey, info []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintext {
		return nil, ErrInvalid
	}
	pub, err := ecdh.X25519().NewPublicKey(recipientKey)
	if err != nil {
		return nil, ErrInvalid
	}
	key, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, ErrInvalid
	}
	result, err := hpke.Seal(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plaintext)
	if err != nil {
		return nil, ErrInvalid
	}
	return result, nil
}

// Open requires the in-memory private key generated for this request. It bounds
// untrusted ciphertext before opening; JSON validation remains the caller's job.
func Open(ciphertext []byte, request wire.SecretIntentFields, privateKey *ecdh.PrivateKey) ([]byte, error) {
	intent, err := wire.NewSecretIntent(request)
	if err != nil {
		return nil, ErrInvalid
	}
	return open(ciphertext, request.RecipientKey, intent.SealingInfo(), privateKey)
}

// OpenAWS opens only ciphertext produced for the exact AWS request context.
func OpenAWS(ciphertext []byte, request wire.AWSIntentFields, privateKey *ecdh.PrivateKey) ([]byte, error) {
	intent, err := wire.NewAWSIntent(request)
	if err != nil {
		return nil, ErrInvalid
	}
	return open(ciphertext, request.RecipientKey, intent.SealingInfo(), privateKey)
}

func open(ciphertext, recipientKey, info []byte, privateKey *ecdh.PrivateKey) ([]byte, error) {
	if len(ciphertext) < Overhead || len(ciphertext) > MaxPlaintext+Overhead || privateKey == nil || privateKey.Curve() != ecdh.X25519() || !bytes.Equal(privateKey.PublicKey().Bytes(), recipientKey) {
		return nil, ErrInvalid
	}
	key, err := hpke.NewDHKEMPrivateKey(privateKey)
	if err != nil {
		return nil, ErrInvalid
	}
	plaintext, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, ciphertext)
	if err != nil {
		return nil, ErrInvalid
	}
	return plaintext, nil
}
