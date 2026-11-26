package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log/slog"
)

const SSHOperation = "ssh"

type CertificateRequest struct {
	Operation       string   `json:"operation,omitempty"`
	V               int      `json:"v"`
	RequestID       string   `json:"requestId"`
	RequesterID     string   `json:"requesterId"`
	CreatedAt       uint64   `json:"createdAt"`
	ExpiresAt       uint64   `json:"expiresAt"`
	Reason          string   `json:"reason"`
	PublicKey       string   `json:"publicKey"`
	HostID          string   `json:"hostId"`
	Account         string   `json:"account"`
	SourceAddresses []string `json:"sourceAddresses"`
	DurationSeconds uint32   `json:"durationSeconds"`
	IntentSignature []byte   `json:"intentSignature"`
}

func (r *CertificateRequest) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return ErrInvalid
	}
	for _, name := range []string{"v", "requestId", "requesterId", "createdAt", "expiresAt", "reason", "publicKey", "hostId", "account", "sourceAddresses", "durationSeconds", "intentSignature"} {
		value, present := fields[name]
		if !present || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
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
	type plain CertificateRequest
	return json.Unmarshal(data, (*plain)(r))
}

// String prevents accidental diagnostic rendering of the signed request and its reason.
func (r CertificateRequest) String() string { return "[certificate request redacted]" }

// LogValue prevents bodies, reasons and signatures entering operational logs.
func (r CertificateRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }
