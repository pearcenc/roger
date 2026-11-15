package broker

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/joshpearce/roger/internal/api"
)

var errCatalogForbidden = errors.New("catalog forbidden")

// Check the current route, revocation and persisted requester grant inside the
// same transaction as reading/replacing the snapshot. Authentication alone is
// insufficient: its enrollment snapshot may already be stale.
func (s *Server) catalogPhone(ctx context.Context, tx *sql.Tx, c caller, hostID string, phoneOnly bool) (string, error) {
	h, ok := s.registry.Hosts[hostID]
	if !ok || h.Kind != "vault" {
		return "", errCatalogForbidden
	}
	phone, err := routedPhone(ctx, tx, h.CAFingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errCatalogForbidden
	}
	if err != nil {
		return "", err
	}
	if phoneOnly {
		if c.PhoneID != phone {
			return "", errCatalogForbidden
		}
		return phone, nil
	}
	if c.RequesterID == "" {
		return "", errCatalogForbidden
	}
	var state, approver string
	var data []byte
	err = tx.QueryRowContext(ctx, "SELECT state,phone_id,hosts FROM requester_enrollments WHERE id=?", c.RequesterID).Scan(&state, &approver, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errCatalogForbidden
	}
	if err != nil {
		return "", err
	}
	var hosts []string
	if json.Unmarshal(data, &hosts) != nil {
		return "", errCatalogForbidden
	}
	if state != "approved" || approver != phone || !slices.Contains(hosts, hostID) {
		return "", errCatalogForbidden
	}
	return phone, nil
}

func catalogProblem(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errCatalogForbidden):
		problem(w, 403, "forbidden", "")
	case errors.Is(err, sql.ErrNoRows):
		problem(w, 404, "catalog_missing", "")
	default:
		problem(w, 500, "internal", "")
	}
}

func (s *Server) publishCatalog(w http.ResponseWriter, r *http.Request) {
	if !s.config.Discovery.Enabled {
		problem(w, 403, "discovery_disabled", "")
		return
	}
	p, err := api.DecodeCatalog(requestBody(r))
	if err != nil {
		decodeProblem(w, err)
		return
	}
	// Persist only the strictly allowlisted typed projection, never submitted
	// bytes, and reject the whole publication if its normalized encoding is large.
	snapshot, err := json.Marshal(p)
	if err != nil || len(snapshot) > api.MaxCatalogBytes {
		problem(w, 400, "bad_request", "")
		return
	}
	host, c := r.PathValue("host"), identity(r)
	stamp, hash := s.now(), digest(snapshot)
	err = s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		phone, err := s.catalogPhone(r.Context(), tx, c, host, true)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(r.Context(), `INSERT INTO metadata_catalogs(host_id,phone_id,published,digest,snapshot) VALUES (?,?,?,?,?)
ON CONFLICT(host_id) DO UPDATE SET phone_id=excluded.phone_id,published=excluded.published,digest=excluded.digest,snapshot=excluded.snapshot`, host, phone, stamp, hash, snapshot)
		return err
	})
	if err != nil {
		catalogProblem(w, err)
		return
	}
	count := uint64(len(p.Items))
	s.audit(r.Context(), "catalog.metadata.published", "published", auditFields{HostID: host, ApproverFingerprint: c.PhoneID, CatalogDigest: hash, ItemCount: &count})
	writeJSON(w, 200, api.CatalogStatus{V: 1, HostID: host, Enabled: true, PublishedAt: &stamp, Digest: hash})
}

func (s *Server) readCatalog(w http.ResponseWriter, r *http.Request) {
	if !s.config.Discovery.Enabled {
		problem(w, 403, "discovery_disabled", "")
		return
	}
	host := r.PathValue("host")
	result := api.PublishedCatalog{V: 1, HostID: host}
	err := s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		phone, err := s.catalogPhone(r.Context(), tx, identity(r), host, false)
		if err != nil {
			return err
		}
		var snapshot []byte
		if err = tx.QueryRowContext(r.Context(), "SELECT published,digest,snapshot FROM metadata_catalogs WHERE host_id=? AND phone_id=?", host, phone).Scan(&result.PublishedAt, &result.Digest, &snapshot); err != nil {
			return err
		}
		p, err := api.DecodeCatalog(snapshot)
		if err != nil {
			return err
		}
		if digest(snapshot) != result.Digest {
			return api.ErrInvalid
		}
		result.Items = p.Items
		return nil
	})
	if err != nil {
		catalogProblem(w, err)
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) catalogStatus(w http.ResponseWriter, r *http.Request) {
	host := r.PathValue("host")
	result := api.CatalogStatus{V: 1, HostID: host, Enabled: s.config.Discovery.Enabled}
	err := s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		phone, err := s.catalogPhone(r.Context(), tx, identity(r), host, true)
		if err != nil {
			return err
		}
		var stamp uint64
		err = tx.QueryRowContext(r.Context(), "SELECT published,digest FROM metadata_catalogs WHERE host_id=? AND phone_id=?", host, phone).Scan(&stamp, &result.Digest)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err == nil {
			result.PublishedAt = &stamp
		}
		return err
	})
	if err != nil {
		catalogProblem(w, err)
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) removeCatalog(w http.ResponseWriter, r *http.Request) {
	if len(requestBody(r)) != 0 {
		problem(w, 400, "bad_request", "")
		return
	}
	host, c := r.PathValue("host"), identity(r)
	err := s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		if _, err := s.catalogPhone(r.Context(), tx, c, host, true); err != nil {
			return err
		}
		// The current operator can remove a retained snapshot from a previous
		// route as well, even when discovery is disabled.
		_, err := tx.ExecContext(r.Context(), "DELETE FROM metadata_catalogs WHERE host_id=?", host)
		return err
	})
	if err != nil {
		catalogProblem(w, err)
		return
	}
	s.audit(r.Context(), "catalog.metadata.removed", "removed", auditFields{HostID: host, ApproverFingerprint: c.PhoneID})
	writeJSON(w, 200, api.CatalogStatus{V: 1, HostID: host, Enabled: s.config.Discovery.Enabled})
}
