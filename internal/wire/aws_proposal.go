package wire

import "regexp"

// AWSProfileProposalFields binds a validated profile revision and proposed grants.
// Callers derive ProfileRevision from the entire validated profile, never a supplied digest.
type AWSProfileProposalFields struct {
	ProposalID      string
	Nonce           []byte
	Audience        string
	AuthorID        string
	CreatedAt       uint64
	ExpiresAt       uint64
	ProfileRevision []byte
	RequestedGrants []string
}

// AWSProfileProposalIntent contains canonical bytes, not trusted configuration.
type AWSProfileProposalIntent struct{ message []byte }

// NewAWSProfileProposalIntent validates and encodes a fixed domain and operation.
func NewAWSProfileProposalIntent(f AWSProfileProposalFields) (*AWSProfileProposalIntent, error) {
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(f.ProposalID) || len(f.Nonce) != 32 ||
		f.Audience == "offline" || !audience(f.Audience) || !identifier(f.AuthorID) ||
		len(f.ProfileRevision) != 32 || f.RequestedGrants == nil || len(f.RequestedGrants) > 32 ||
		f.ExpiresAt < f.CreatedAt || f.ExpiresAt-f.CreatedAt < 300 || f.ExpiresAt-f.CreatedAt > 3600 {
		return nil, ErrInvalid
	}
	for i, id := range f.RequestedGrants {
		if !identifier(id) || i > 0 && id <= f.RequestedGrants[i-1] {
			return nil, ErrInvalid
		}
	}
	var e Encoder
	for _, v := range [][]byte{[]byte("roger.aws-profile-proposal.v1"), []byte("aws-profile-proposal"), []byte(f.ProposalID), f.Nonce, []byte(f.Audience), []byte(f.AuthorID)} {
		if err := e.String(v); err != nil {
			return nil, err
		}
	}
	e.Uint64(f.CreatedAt)
	e.Uint64(f.ExpiresAt)
	if err := e.String(f.ProfileRevision); err != nil {
		return nil, err
	}
	e.Uint32(uint32(len(f.RequestedGrants)))
	for _, id := range f.RequestedGrants {
		if err := e.String([]byte(id)); err != nil {
			return nil, err
		}
	}
	return &AWSProfileProposalIntent{message: e.Bytes()}, nil
}

// Message returns an independent copy of the exact signing bytes.
func (i *AWSProfileProposalIntent) Message() []byte { return append([]byte(nil), i.message...) }
