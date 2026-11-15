package api

import (
	"encoding/json"
	"log/slog"
)

type Host struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Kind          string    `json:"kind"`
	Address       string    `json:"address,omitempty"`
	Port          int       `json:"port,omitempty"`
	CAFingerprint string    `json:"caFingerprint,omitempty"`
	Accounts      *[]string `json:"accounts,omitempty"`
}

func (h *Host) UnmarshalJSON(data []byte) error {
	type plain Host
	var value plain
	if json.Unmarshal(data, &value) != nil {
		return ErrInvalid
	}
	if value.Kind == "vault" {
		var fields map[string]json.RawMessage
		if json.Unmarshal(data, &fields) != nil {
			return ErrInvalid
		}
		for _, name := range []string{"address", "port", "accounts"} {
			if _, ok := fields[name]; ok {
				return ErrInvalid
			}
		}
	}
	*h = Host(value)
	return nil
}

type Hosts struct {
	V              int    `json:"v"`
	ManifestDigest string `json:"manifestDigest"`
	Hosts          []Host `json:"hosts"`
}
type Registration struct {
	V            int    `json:"v"`
	DeviceLabel  string `json:"deviceLabel"`
	TransportKey string `json:"transportKey"`
	CAKey        string `json:"caKey"`
}
type Phone struct {
	V              int    `json:"v"`
	PhoneID        string `json:"phoneId"`
	CAFingerprint  string `json:"caFingerprint"`
	ServerTime     uint64 `json:"serverTime,omitempty"`
	PushConfigured *bool  `json:"pushConfigured,omitempty"`
}
type ApprovalSummary struct {
	RequestID string `json:"requestId"`
	CreatedAt uint64 `json:"createdAt"`
	ExpiresAt uint64 `json:"expiresAt"`
}
type Approvals struct {
	V          int               `json:"v"`
	ServerTime uint64            `json:"serverTime"`
	Approvals  []ApprovalSummary `json:"approvals"`
}
type Approval struct {
	V          int             `json:"v"`
	ServerTime uint64          `json:"serverTime"`
	State      string          `json:"state"`
	Request    json.RawMessage `json:"request"`
}
type Decision struct {
	V            int     `json:"v"`
	Decision     string  `json:"decision"`
	Certificate  *string `json:"certificate,omitempty"`
	SealedResult *string `json:"sealedResult,omitempty"`
	DenialCode   *string `json:"denialCode,omitempty"`
	DenialReason *string `json:"denialReason,omitempty"`
}
type State struct {
	V             int     `json:"v"`
	RequestID     string  `json:"requestId"`
	State         string  `json:"state"`
	CreatedAt     uint64  `json:"createdAt"`
	ExpiresAt     uint64  `json:"expiresAt"`
	DecidedAt     uint64  `json:"decidedAt,omitempty"`
	Certificate   string  `json:"certificate,omitempty"`
	SealedResult  string  `json:"sealedResult,omitempty"`
	CAFingerprint string  `json:"caFingerprint,omitempty"`
	Serial        string  `json:"serial,omitempty"`
	DenialCode    string  `json:"denialCode,omitempty"`
	DenialReason  *string `json:"denialReason,omitempty"`
}
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	State   string `json:"state,omitempty"`
}
type Error struct {
	Error ErrorDetail `json:"error"`
}

// String prevents accidental diagnostic rendering of a denial note or certificate.
func (d Decision) String() string { return "[decision redacted]" }

// LogValue keeps decision payloads out of service logs.
func (d Decision) LogValue() slog.Value { return slog.StringValue(d.String()) }

// String prevents accidental diagnostic rendering of result payloads.
func (s State) String() string { return "[request state redacted]" }

// LogValue keeps result bodies and denial notes out of service logs.
func (s State) LogValue() slog.Value { return slog.StringValue(s.String()) }
