package intents

import (
	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/wire"
)

// Secret selects the canonical secret domain after the configured host kind
// has been checked by the caller. It grants no authorization itself.
func Secret(r api.SecretRequest, audience string) (*wire.SecretIntent, error) {
	if r.V != 1 {
		return nil, api.ErrInvalid
	}
	return wire.NewSecretIntent(wire.SecretIntentFields{RequestID: r.RequestID, Audience: audience,
		RequesterID: r.RequesterID, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Reason: r.Reason,
		HostID: r.HostID, RecipientKey: r.RecipientKey, ItemID: r.ItemID, ItemName: r.ItemName})
}
