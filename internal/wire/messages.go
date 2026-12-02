package wire

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"regexp"
	"strings"
)

// SecretIntentFields is unvalidated input. Both item pointers must be absent
// for a list, or both present and valid for a release.
type SecretIntentFields struct {
	RequestID    string  `json:"requestId"`
	Audience     string  `json:"audience"`
	RequesterID  string  `json:"requesterId"`
	CreatedAt    uint64  `json:"createdAt"`
	ExpiresAt    uint64  `json:"expiresAt"`
	Reason       string  `json:"reason"`
	HostID       string  `json:"hostId"`
	RecipientKey []byte  `json:"recipientKey"`
	ItemID       *string `json:"itemId,omitempty"`
	ItemName     *string `json:"itemName,omitempty"`
}

// SecretIntent binds a request to its exact intent and HPKE info bytes.
// Construction checks syntax, not enrollment, time skew or authorization.
type SecretIntent struct{ message, info []byte }

// These signed selectors cannot collide with operator-chosen entry IDs.
const OnlyVault = "@only"
const VaultDirectory = "@vaults"

// NewSecretIntent builds PRO-024 and the PRO-050 context without repairing input.
func NewSecretIntent(f SecretIntentFields) (*SecretIntent, error) {
	validTarget := identifier(f.HostID) || f.HostID == OnlyVault || (f.HostID == VaultDirectory && f.ItemID == nil && f.ItemName == nil)
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(f.RequestID) || !identifier(f.RequesterID) || !validTarget || f.Audience == "offline" || !audience(f.Audience) || f.ExpiresAt < f.CreatedAt || f.ExpiresAt-f.CreatedAt < 30 || f.ExpiresAt-f.CreatedAt > 300 || !reason(f.Reason) || len(f.RecipientKey) != 32 {
		return nil, ErrInvalid
	}
	id, name := "", ""
	switch {
	case f.ItemID == nil && f.ItemName == nil:
	case f.ItemID != nil && f.ItemName != nil:
		id, name = *f.ItemID, *f.ItemName
		if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`).MatchString(id) || name == "" || !reason(name) {
			return nil, ErrInvalid
		}
	default:
		return nil, ErrInvalid
	}
	var e Encoder
	for _, s := range []string{"roger.secret-intent.v1", f.RequestID, f.Audience, f.RequesterID} {
		if err := e.String([]byte(s)); err != nil {
			return nil, err
		}
	}
	e.Uint64(f.CreatedAt)
	e.Uint64(f.ExpiresAt)
	for _, b := range [][]byte{[]byte(f.Reason), []byte(f.HostID), f.RecipientKey, []byte(id), []byte(name)} {
		if err := e.String(b); err != nil {
			return nil, err
		}
	}
	var info Encoder
	for _, s := range []string{"roger.secret-release.v1", f.RequestID, f.HostID, id, name} {
		if err := info.String([]byte(s)); err != nil {
			return nil, err
		}
	}
	return &SecretIntent{e.Bytes(), info.Bytes()}, nil
}

// Message returns independent signing bytes.
func (i *SecretIntent) Message() []byte { return append([]byte(nil), i.message...) }

// SealingInfo returns the canonical PRO-050 context for single-shot HPKE.
func (i *SecretIntent) SealingInfo() []byte { return append([]byte(nil), i.info...) }

// HTTPAuthFields carries the exact target and body sent by the HTTP transport.
type HTTPAuthFields struct {
	Audience string `json:"audience"`
	Key      string `json:"key"`
	Method   string `json:"method"`
	Target   string `json:"target"`
	TS       uint64 `json:"ts"`
	Body     []byte `json:"body"`
}

// HTTPAuthMessage builds PRO-017 bytes. It hashes the actual body and never
// decodes, sorts, or normalizes the signed request target.
func HTTPAuthMessage(f HTTPAuthFields) ([]byte, error) {
	digest := strings.TrimPrefix(f.Key, "SHA256:")
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(digest)
	if err != nil || !strings.HasPrefix(f.Key, "SHA256:") || len(decoded) != 32 || f.Audience == "offline" || !audience(f.Audience) || !regexp.MustCompile(`^[A-Z]+$`).MatchString(f.Method) || !strings.HasPrefix(f.Target, "/") || strings.HasPrefix(f.Target, "//") || len(f.Body) > 65536 {
		return nil, ErrInvalid
	}
	for _, b := range []byte(f.Target) {
		if b < 33 || b > 126 || b == '#' {
			return nil, ErrInvalid
		}
	}
	var e Encoder
	for _, s := range []string{"roger.http-auth.v1", f.Audience, f.Key, f.Method, f.Target} {
		if err := e.String([]byte(s)); err != nil {
			return nil, err
		}
	}
	e.Uint64(f.TS)
	hash := sha256.Sum256(f.Body)
	if err := e.String(hash[:]); err != nil {
		return nil, err
	}
	return e.Bytes(), nil
}

// VerifyApplicationSignature verifies a raw PRO-015 signature and a strictly
// parsed bare SSH public blob. Callers choose the message kind and enrolled key.
func VerifyApplicationSignature(blob, message, signature []byte) bool {
	if len(signature) != 64 {
		return false
	}
	d, err := NewDecoder(blob, 256)
	if err != nil {
		return false
	}
	algorithm, err := d.String(32)
	if err != nil {
		return false
	}
	switch string(algorithm) {
	case "ssh-ed25519":
		raw, err := d.String(32)
		return err == nil && len(raw) == 32 && d.End() == nil && ed25519.Verify(raw, message, signature)
	case "ecdsa-sha2-nistp256":
		curve, err := d.String(16)
		if err != nil || string(curve) != "nistp256" {
			return false
		}
		raw, err := d.String(65)
		if err != nil || len(raw) != 65 || raw[0] != 4 || d.End() != nil {
			return false
		}
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		if err != nil {
			return false
		}
		r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
		order := elliptic.P256().Params().N
		if r.Sign() == 0 || s.Sign() == 0 || r.Cmp(order) >= 0 || s.Cmp(order) >= 0 {
			return false
		}
		hash := sha256.Sum256(message)
		return ecdsa.Verify(key, hash[:], r, s)
	default:
		return false
	}
}
