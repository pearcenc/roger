package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log/slog"
)

// SudoOperation selects the sudo authentication intent and certificate profile.
const SudoOperation = "sudo-auth"

// SudoRequest carries one fresh PAM approval intent. Terminal is required and
// uses an empty string for attempts without a terminal.
type SudoRequest struct {
	Operation       string `json:"operation"`
	V               int    `json:"v"`
	RequestID       string `json:"requestId"`
	RequesterID     string `json:"requesterId"`
	CreatedAt       uint64 `json:"createdAt"`
	ExpiresAt       uint64 `json:"expiresAt"`
	HostID          string `json:"hostId"`
	Invoker         string `json:"invoker"`
	Terminal        string `json:"terminal"`
	CallbackAccount string `json:"callbackAccount"`
	PublicKey       string `json:"publicKey"`
	IntentSignature []byte `json:"intentSignature"`
}

// UnmarshalJSON requires every member and a canonical detached signature.
// Decode and DecodeV1 additionally reject unknown and duplicate members.
func (r *SudoRequest) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return ErrInvalid
	}
	for _, name := range []string{"operation", "v", "requestId", "requesterId", "createdAt",
		"expiresAt", "hostId", "invoker", "terminal", "callbackAccount", "publicKey", "intentSignature"} {
		raw, present := fields[name]
		if !present || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return ErrInvalid
		}
	}
	var signature string
	if json.Unmarshal(fields["intentSignature"], &signature) != nil {
		return ErrInvalid
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(signature)
	if err != nil || len(decoded) != 64 || base64.StdEncoding.EncodeToString(decoded) != signature {
		return ErrInvalid
	}
	type plain SudoRequest
	return json.Unmarshal(data, (*plain)(r))
}

// String keeps terminal information and signed requests out of diagnostics.
func (r SudoRequest) String() string { return "[sudo request redacted]" }

// LogValue prevents structured logs from revealing the request.
func (r SudoRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }
