package broker

import (
	"context"
	"database/sql"
)

// Resolve on each use: bootstrap may finish after startup. A missing or revoked
// default must never fall back to another phone, including after deletion.
const routedPhoneQuery = `SELECT id FROM phones WHERE revoked=0 AND
 ((?<>'' AND ca_fingerprint=?) OR (?='' AND id=(SELECT default_phone_id FROM meta)))`

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func routedPhone(ctx context.Context, db rowQuerier, fingerprint string) (string, error) {
	var id string
	err := db.QueryRowContext(ctx, routedPhoneQuery, fingerprint, fingerprint, fingerprint).Scan(&id)
	return id, err
}

func (s *Server) hostRoutedTo(ctx context.Context, hostID, phoneID string) bool {
	host, ok := s.registry.Hosts[hostID]
	if !ok {
		return false
	}
	id, err := routedPhone(ctx, s.store.read, host.CAFingerprint)
	return err == nil && id == phoneID
}
