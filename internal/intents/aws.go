package intents

import (
	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/wire"
)

// AWS validates the fixed operation and builds signing bytes. It does not verify
// a signature, profile trust, freshness or grants; those are caller obligations.
func AWS(r api.AWSRequest, audience string) (*wire.AWSIntent, error) {
	if r.V != 1 || r.Operation != "aws-session" {
		return nil, api.ErrInvalid
	}
	return wire.NewAWSIntent(wire.AWSIntentFields{RequestID: r.RequestID, Nonce: r.Nonce, Audience: audience, RequesterID: r.RequesterID, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, ProfileID: r.ProfileID, ProfileRevision: r.ProfileRevision, Duration: r.Duration, Reason: r.Reason, RecipientKey: r.RecipientKey})
}

// ParseAWS applies the strict 64 KiB v1 boundary and canonical field validation.
// This isolated parser is not registered with a broker route.
func ParseAWS(data []byte, audience string) (api.AWSRequest, error) {
	var r api.AWSRequest
	if err := api.DecodeV1(data, &r); err != nil {
		return api.AWSRequest{}, err
	}
	if _, err := AWS(r, audience); err != nil {
		return api.AWSRequest{}, err
	}
	return r, nil
}
