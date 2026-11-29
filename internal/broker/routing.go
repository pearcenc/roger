package broker

import (
	"context"
	"database/sql"
)

// Resolve on each use: bootstrap may finish after startup. A missing or revoked
// default must never fall back to another phone, including after deletion.
const routedPhoneQuery = "SELECT id FROM phones WHERE revoked=0 AND id=(SELECT default_phone_id FROM meta)"

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func routedPhone(ctx context.Context, db rowQuerier) (string, error) {
	var id string
	err := db.QueryRowContext(ctx, routedPhoneQuery).Scan(&id)
	return id, err
}

func phoneAvailable(ctx context.Context, store *Store, phoneID string) bool {
	id, err := routedPhone(ctx, store.read)
	return err == nil && id == phoneID
}
