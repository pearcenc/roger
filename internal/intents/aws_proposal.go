package intents

import (
	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/awsprofile"
	"github.com/joshpearce/roger/internal/wire"
)

// AWSProfileProposal derives the digest from validated settings and binds every
// proposed grant. Signature, author trust, current time and acceptance are separate checks.
func AWSProfileProposal(r api.AWSProfileProposal, audience string) (*wire.AWSProfileProposalIntent, error) {
	if r.V != 1 || r.Operation != "aws-profile-proposal" {
		return nil, api.ErrInvalid
	}
	profile, err := awsprofile.Parse(r.Profile)
	if err != nil {
		return nil, err
	}
	revision := profile.Revision()
	return wire.NewAWSProfileProposalIntent(wire.AWSProfileProposalFields{ProposalID: r.ProposalID, Nonce: r.Nonce, Audience: audience, AuthorID: r.AuthorID, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, ProfileRevision: revision[:], RequestedGrants: r.RequestedGrants})
}

// ParseAWSProfileProposal validates the entire envelope and nested profile.
func ParseAWSProfileProposal(data []byte, audience string) (api.AWSProfileProposal, error) {
	var r api.AWSProfileProposal
	if err := api.DecodeV1(data, &r); err != nil {
		return api.AWSProfileProposal{}, err
	}
	if _, err := AWSProfileProposal(r, audience); err != nil {
		return api.AWSProfileProposal{}, err
	}
	return r, nil
}
