package wire

import "regexp"

// AWSIntentFields is unvalidated input for the isolated AWS release codec.
// Binary fields contain public bytes only. This is not an HTTP request schema.
type AWSIntentFields struct {
	RequestID       string `json:"requestId"`
	Nonce           []byte `json:"nonce"`
	Audience        string `json:"audience"`
	RequesterID     string `json:"requesterId"`
	CreatedAt       uint64 `json:"createdAt"`
	ExpiresAt       uint64 `json:"expiresAt"`
	ProfileID       string `json:"profileId"`
	ProfileRevision []byte `json:"profileRevision"`
	Duration        uint32 `json:"duration"`
	Reason          string `json:"reason"`
	RecipientKey    []byte `json:"recipientKey"`
}

// AWSIntent contains validated signing bytes, never authorization. Callers must
// separately enforce trusted profile revision, grants, freshness and replay rules.
type AWSIntent struct{ message, info []byte }

// NewAWSIntent encodes the AWS-013 intent with a fixed operation/domain. No
// signed value is normalized. Offline audiences are forbidden for AWS.
func NewAWSIntent(f AWSIntentFields) (*AWSIntent, error) {
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(f.RequestID) ||
		!identifier(f.RequesterID) || !identifier(f.ProfileID) ||
		f.Audience == "offline" || !audience(f.Audience) ||
		len(f.Nonce) != 32 || len(f.ProfileRevision) != 32 || len(f.RecipientKey) != 32 ||
		f.Duration != 900 || !reason(f.Reason) || f.ExpiresAt < f.CreatedAt ||
		f.ExpiresAt-f.CreatedAt < 30 || f.ExpiresAt-f.CreatedAt > 300 {
		return nil, ErrInvalid
	}
	var e Encoder
	for _, v := range [][]byte{[]byte("roger.aws-request-intent.v1"), []byte("aws-session"), []byte(f.RequestID), f.Nonce, []byte(f.Audience), []byte(f.RequesterID)} {
		if err := e.String(v); err != nil {
			return nil, err
		}
	}
	e.Uint64(f.CreatedAt)
	e.Uint64(f.ExpiresAt)
	for _, v := range [][]byte{[]byte(f.ProfileID), f.ProfileRevision} {
		if err := e.String(v); err != nil {
			return nil, err
		}
	}
	e.Uint32(f.Duration)
	for _, v := range [][]byte{[]byte(f.Reason), f.RecipientKey} {
		if err := e.String(v); err != nil {
			return nil, err
		}
	}
	var info Encoder
	for _, v := range [][]byte{[]byte("roger.aws-credential-release.v1"), []byte(f.RequestID), []byte(f.Audience), []byte(f.ProfileID), f.ProfileRevision} {
		if err := info.String(v); err != nil {
			return nil, err
		}
	}
	info.Uint32(f.Duration)
	return &AWSIntent{message: e.Bytes(), info: info.Bytes()}, nil
}

// Message returns an independent copy of the exact canonical signing bytes.
func (i *AWSIntent) Message() []byte { return append([]byte(nil), i.message...) }

// SealingInfo binds an AWS credential result to the exact request and accepted
// profile revision. It contains public context only.
func (i *AWSIntent) SealingInfo() []byte { return append([]byte(nil), i.info...) }
