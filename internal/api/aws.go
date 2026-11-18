package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log/slog"
)

// AWSRequest is the isolated AWS release body. Audience comes from the configured
// broker origin, never this body. Existing approval routes do not accept it yet.
type AWSRequest struct {
	V               int    `json:"v"`
	Operation       string `json:"operation"`
	RequestID       string `json:"requestId"`
	Nonce           []byte `json:"nonce"`
	RequesterID     string `json:"requesterId"`
	CreatedAt       uint64 `json:"createdAt"`
	ExpiresAt       uint64 `json:"expiresAt"`
	ProfileID       string `json:"profileId"`
	ProfileRevision []byte `json:"profileRevision"`
	Duration        uint32 `json:"duration"`
	Reason          string `json:"reason"`
	RecipientKey    []byte `json:"recipientKey"`
	IntentSignature []byte `json:"intentSignature"`
}

// AWSApproval is returned only to the selected active phone. The broker does
// not interpret local profile grants or obtain provider credentials.
type AWSApproval struct {
	V          int        `json:"v"`
	ServerTime uint64     `json:"serverTime"`
	State      string     `json:"state"`
	Request    AWSRequest `json:"request"`
}

// UnmarshalJSON rejects absent/null fields and noncanonical binary encodings.
// Use DecodeV1 for duplicate, unknown, case-alias and body-size checks.
func (r *AWSRequest) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return ErrInvalid
	}
	for _, name := range []string{"v", "operation", "requestId", "nonce", "requesterId", "createdAt", "expiresAt", "profileId", "profileRevision", "duration", "reason", "recipientKey", "intentSignature"} {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return ErrInvalid
		}
	}
	for name, size := range map[string]int{"nonce": 32, "profileRevision": 32, "recipientKey": 32, "intentSignature": 64} {
		var text string
		if json.Unmarshal(fields[name], &text) != nil {
			return ErrInvalid
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(text)
		if err != nil || len(decoded) != size || base64.StdEncoding.EncodeToString(decoded) != text {
			return ErrInvalid
		}
	}
	type plain AWSRequest
	var result plain
	if json.Unmarshal(data, &result) != nil {
		return ErrInvalid
	}
	if result.Operation != "aws-session" {
		return ErrInvalid
	}
	*r = AWSRequest(result)
	return nil
}

// String prevents request reasons and signatures entering diagnostics.
func (r AWSRequest) String() string { return "[AWS request redacted]" }

// LogValue redacts the complete request in structured logs.
func (r AWSRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }
