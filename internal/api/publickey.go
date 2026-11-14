package api

import (
	"bytes"
	"encoding/base64"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ParsePublicKey accepts one bare Ed25519 or P-256 public key line, never
// authorized_keys options, certificates, private-key material or trailing data.
func ParsePublicKey(text string) (ssh.PublicKey, error) {
	if len(text) > 8192 {
		return nil, ErrInvalid
	}
	line := strings.TrimSuffix(strings.TrimSuffix(text, "\n"), "\r")
	for _, b := range []byte(line) {
		if b < 32 || b == 127 {
			return nil, ErrInvalid
		}
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" || len(parts[1]) > 344 {
		return nil, ErrInvalid
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(raw) > 256 || base64.StdEncoding.EncodeToString(raw) != parts[1] {
		return nil, ErrInvalid
	}
	key, err := ssh.ParsePublicKey(raw)
	if err != nil || key.Type() != parts[0] || !bytes.Equal(key.Marshal(), raw) {
		return nil, ErrInvalid
	}
	if key.Type() != ssh.KeyAlgoED25519 && key.Type() != ssh.KeyAlgoECDSA256 {
		return nil, ErrInvalid
	}
	return key, nil
}
