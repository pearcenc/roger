package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log/slog"
)

// AWSProfileProposal is a public signed envelope. The embedded profile requires
// separate strict validation before building or verifying its signed intent.
type AWSProfileProposal struct {
	V               int             `json:"v"`
	Operation       string          `json:"operation"`
	ProposalID      string          `json:"proposalId"`
	Nonce           []byte          `json:"nonce"`
	AuthorID        string          `json:"authorId"`
	CreatedAt       uint64          `json:"createdAt"`
	ExpiresAt       uint64          `json:"expiresAt"`
	Profile         json.RawMessage `json:"profile"`
	RequestedGrants []string        `json:"requestedGrants"`
	IntentSignature []byte          `json:"intentSignature"`
}

// UnmarshalJSON checks required fields and canonical binary encodings. Use
// DecodeV1 for body limits, duplicates and exact member-name checks.
func (r *AWSProfileProposal) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return ErrInvalid
	}
	for _, name := range []string{"v", "operation", "proposalId", "nonce", "authorId", "createdAt", "expiresAt", "profile", "requestedGrants", "intentSignature"} {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return ErrInvalid
		}
	}
	for name, size := range map[string]int{"nonce": 32, "intentSignature": 64} {
		var text string
		if json.Unmarshal(fields[name], &text) != nil {
			return ErrInvalid
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(text)
		if err != nil || len(decoded) != size || base64.StdEncoding.EncodeToString(decoded) != text {
			return ErrInvalid
		}
	}
	type plain AWSProfileProposal
	var result plain
	if json.Unmarshal(data, &result) != nil || result.Operation != "aws-profile-proposal" {
		return ErrInvalid
	}
	*r = AWSProfileProposal(result)
	return nil
}

// String prevents profiles and signatures entering diagnostics.
func (r AWSProfileProposal) String() string { return "[AWS profile proposal redacted]" }

// LogValue redacts the whole proposal from structured logs.
func (r AWSProfileProposal) LogValue() slog.Value { return slog.StringValue(r.String()) }

// AWSProposalDecision is immutable; acceptance acknowledges configuration only.
type AWSProposalDecision struct {
	V        int    `json:"v"`
	Decision string `json:"decision"`
}

// AWSProposalState never contains provider state or credential material.
type AWSProposalState struct {
	V          int                 `json:"v"`
	ProposalID string              `json:"proposalId"`
	State      string              `json:"state"`
	ExpiresAt  uint64              `json:"expiresAt"`
	Proposal   *AWSProfileProposal `json:"proposal,omitempty"`
}

// AWSProposalQueue lists identifiers only, keeping responses bounded.
type AWSProposalQueue struct {
	V         int      `json:"v"`
	Proposals []string `json:"proposals"`
}
