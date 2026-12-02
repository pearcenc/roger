package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log/slog"

	"github.com/joshpearce/roger/internal/wire"
)

// SecretRequest carries only signed requester metadata, never a vault token or
// plaintext. Nil item members mean a list; explicit nulls are invalid.
type SecretRequest struct {
	Operation       string  `json:"operation,omitempty"`
	V               int     `json:"v"`
	RequestID       string  `json:"requestId"`
	RequesterID     string  `json:"requesterId"`
	CreatedAt       uint64  `json:"createdAt"`
	ExpiresAt       uint64  `json:"expiresAt"`
	Reason          string  `json:"reason"`
	HostID          string  `json:"hostId"`
	RecipientKey    []byte  `json:"recipientKey"`
	ItemID          *string `json:"itemId,omitempty"`
	ItemName        *string `json:"itemName,omitempty"`
	IntentSignature []byte  `json:"intentSignature"`
}

const (
	VaultDirectoryOperation = "vault-directory"
	VaultListOperation      = "vault-list"
	VaultReadOperation      = "vault-read"
)

func (r SecretRequest) ExpectedOperation() string {
	if r.HostID == wire.VaultDirectory {
		return VaultDirectoryOperation
	}
	if r.ItemID == nil {
		return VaultListOperation
	}
	return VaultReadOperation
}

func (r *SecretRequest) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return ErrInvalid
	}
	for _, name := range []string{"v", "requestId", "requesterId", "createdAt", "expiresAt", "reason", "hostId", "recipientKey", "intentSignature"} {
		value, present := fields[name]
		if !present || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return ErrInvalid
		}
	}
	for _, name := range []string{"itemId", "itemName"} {
		if value, ok := fields[name]; ok && bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return ErrInvalid
		}
	}
	for name, size := range map[string]int{"recipientKey": 32, "intentSignature": 64} {
		var value string
		if json.Unmarshal(fields[name], &value) != nil {
			return ErrInvalid
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil || len(decoded) != size || base64.StdEncoding.EncodeToString(decoded) != value {
			return ErrInvalid
		}
	}
	type plain SecretRequest
	return json.Unmarshal(data, (*plain)(r))
}

func (r SecretRequest) String() string       { return "[secret request redacted]" }
func (r SecretRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }
