package broker

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/joshpearce/roger/internal/api"
	"golang.org/x/crypto/ssh"
)

type enrolledRequester struct {
	api.Enrollment
	Decision []byte
}

func scanEnrollment(row interface{ Scan(...any) error }) (enrolledRequester, error) {
	var e enrolledRequester
	err := row.Scan(&e.ID, &e.Label, &e.PublicKey, &e.Fingerprint, &e.State, &e.Decision, &e.ExpiresAt)
	e.V = 1
	return e, err
}

const enrollmentColumns = "id,label,public_key,fingerprint,state,decision,expires"

const enrollmentLifetime = 600

var errEnrollmentExpired = errors.New("enrollment expired")

func (s *Store) enrollment(ctx context.Context, fingerprint string) (enrolledRequester, error) {
	return scanEnrollment(s.read.QueryRowContext(ctx, "SELECT "+enrollmentColumns+" FROM requester_enrollments WHERE fingerprint=?", fingerprint))
}
func (s *Server) registerRequester(w http.ResponseWriter, r *http.Request, body []byte) {
	var v api.RequesterRegistration
	if err := api.DecodeV1(body, &v); err != nil {
		decodeProblem(w, err)
		return
	}
	if !idPattern.MatchString(v.ID) || strings.TrimSpace(v.Label) == "" || !utf8.ValidString(v.Label) || len(v.Label) > 256 {
		problem(w, 400, "bad_request", "")
		return
	}
	key, err := api.ParsePublicKey(v.PublicKey)
	if err != nil || key.Type() != ssh.KeyAlgoED25519 {
		problem(w, 400, "bad_request", "")
		return
	}
	if _, err = s.authenticate(r.Context(), r, body, key); err != nil {
		problem(w, 401, "unauthenticated", "")
		return
	}
	if observed, ok := w.(*auditResponse); ok {
		observed.caller = caller{RequesterID: v.ID}
	}
	fp := ssh.FingerprintSHA256(key)
	created := false
	err = s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		var revoked bool
		if err := tx.QueryRowContext(r.Context(), "SELECT EXISTS (SELECT 1 FROM revoked_requesters WHERE fingerprint=?)", fp).Scan(&revoked); err != nil {
			return err
		}
		if revoked {
			return errForbidden
		}
		now := s.now()
		if _, err := tx.ExecContext(r.Context(), "DELETE FROM requester_enrollments WHERE state='pending' AND expires<=?", now); err != nil {
			return err
		}
		var old []byte
		err := tx.QueryRowContext(r.Context(), "SELECT body FROM requester_enrollments WHERE id=? OR fingerprint=?", v.ID, fp).Scan(&old)
		if err == nil {
			if !bytes.Equal(old, body) {
				return errConflict
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = routedPhone(r.Context(), tx)
		if errors.Is(err, sql.ErrNoRows) {
			return errForbidden
		}
		if err != nil {
			return err
		}
		var pending int
		if err = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM requester_enrollments WHERE state='pending'").Scan(&pending); err != nil {
			return err
		}
		if pending >= s.config.Limits.PendingTotal {
			return errRateLimited
		}
		_, err = tx.ExecContext(r.Context(), "INSERT INTO requester_enrollments(id,label,public_key,fingerprint,body,state,expires) VALUES (?,?,?,?,?,'pending',?)", v.ID, v.Label, v.PublicKey, fp, body, now+enrollmentLifetime)
		created = err == nil
		return err
	})
	if err != nil {
		enrollmentProblem(w, err)
		return
	}
	e, err := s.store.enrollment(r.Context(), fp)
	if err != nil {
		problem(w, 500, "internal", "")
		return
	}
	if created {
		s.audit(r.Context(), "requester.enrollment.requested", e.State, auditFields{RequesterID: v.ID, RequesterFingerprint: fp})
	}
	writeJSON(w, 200, e.Enrollment)
}
func enrollmentProblem(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errEnrollmentExpired):
		problem(w, 409, "enrollment_expired", "")
	case errors.Is(err, errConflict):
		problem(w, 409, "conflict", "")
	case errors.Is(err, errForbidden):
		problem(w, 403, "forbidden", "")
	case errors.Is(err, errRateLimited):
		w.Header().Set("Retry-After", "5")
		problem(w, 429, "rate_limited", "")
	default:
		problem(w, 500, "internal", "")
	}
}
func (s *Server) requesterMe(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.Enrollment == nil {
		problem(w, 403, "forbidden", "")
		return
	}
	writeJSON(w, 200, c.Enrollment.Enrollment)
}
func (s *Server) enrollments(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.PhoneID == "" {
		problem(w, 403, "forbidden", "")
		return
	}
	rows, err := s.store.read.QueryContext(r.Context(), "SELECT "+enrollmentColumns+" FROM requester_enrollments WHERE state='pending' AND expires>? ORDER BY id LIMIT 50", s.now())
	if err != nil {
		problem(w, 500, "internal", "")
		return
	}
	defer rows.Close()
	response := api.Enrollments{V: 1, Enrollments: []api.Enrollment{}}
	for rows.Next() {
		e, err := scanEnrollment(rows)
		if err != nil {
			problem(w, 500, "internal", "")
			return
		}
		response.Enrollments = append(response.Enrollments, e.Enrollment)
	}
	if rows.Err() != nil {
		problem(w, 500, "internal", "")
		return
	}
	writeJSON(w, 200, response)
}
func (s *Server) decideEnrollment(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.PhoneID == "" {
		problem(w, 403, "forbidden", "")
		return
	}
	var d api.EnrollmentDecision
	body := requestBody(r)
	if err := api.DecodeV1(body, &d); err != nil {
		decodeProblem(w, err)
		return
	}
	if !authFingerprint(d.Fingerprint) || d.ExpiresAt == 0 || (d.Decision != "approved" && d.Decision != "denied") {
		problem(w, 400, "bad_request", "")
		return
	}
	var saved enrolledRequester
	changed := false
	err := s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		e, err := scanEnrollment(tx.QueryRowContext(r.Context(), "SELECT "+enrollmentColumns+" FROM requester_enrollments WHERE id=? AND fingerprint=? AND expires=?", r.PathValue("id"), d.Fingerprint, d.ExpiresAt))
		if errors.Is(err, sql.ErrNoRows) {
			return errEnrollmentExpired
		}
		if err != nil {
			return err
		}
		if e.State != "pending" {
			if !bytes.Equal(e.Decision, body) {
				return errConflict
			}
			saved = e
			return nil
		}
		if e.ExpiresAt <= s.now() {
			return errEnrollmentExpired
		}
		_, err = tx.ExecContext(r.Context(), "UPDATE requester_enrollments SET state=?,decision=? WHERE id=? AND state='pending'", d.Decision, body, e.ID)
		changed = err == nil
		e.State = d.Decision
		saved = e
		return err
	})
	if err != nil {
		enrollmentProblem(w, err)
		return
	}
	if changed {
		s.audit(r.Context(), "requester.enrollment.decided", saved.State, auditFields{RequesterID: saved.ID, ApproverFingerprint: c.PhoneID})
	}
	writeJSON(w, 200, saved.Enrollment)
}

// Revocation commits with queue cleanup. Retaining the key fingerprint prevents
// registration under either the same or a different requester ID.
func (s *Server) revokeRequester(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.PhoneID == "" {
		problem(w, 403, "forbidden", "")
		return
	}
	var v api.RequesterRevocation
	if err := api.DecodeV1(requestBody(r), &v); err != nil {
		decodeProblem(w, err)
		return
	}
	id := r.PathValue("id")
	if !idPattern.MatchString(id) || !authFingerprint(v.Fingerprint) {
		problem(w, 400, "bad_request", "")
		return
	}
	var expired []string
	var changed bool
	err := s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		var state string
		err := tx.QueryRowContext(r.Context(), "SELECT state FROM requester_enrollments WHERE id=? AND fingerprint=?", id, v.Fingerprint).Scan(&state)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var revoked bool
		if err = tx.QueryRowContext(r.Context(), "SELECT EXISTS (SELECT 1 FROM revoked_requesters WHERE fingerprint=?)", v.Fingerprint).Scan(&revoked); err != nil || revoked {
			return err
		}
		if _, err = tx.ExecContext(r.Context(), "INSERT INTO revoked_requesters(fingerprint) VALUES (?)", v.Fingerprint); err != nil {
			return err
		}
		changed = true
		if state != "approved" && state != "pending" {
			return nil
		}
		if _, err = tx.ExecContext(r.Context(), "UPDATE requester_enrollments SET state='denied',decision=NULL WHERE id=? AND fingerprint=?", id, v.Fingerprint); err != nil {
			return err
		}
		rows, err := tx.QueryContext(r.Context(), "UPDATE requests SET state='expired',decided=? WHERE requester_id=? AND state='pending' RETURNING id", s.now(), id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var requestID string
			if err = rows.Scan(&requestID); err != nil {
				return err
			}
			expired = append(expired, requestID)
		}
		return rows.Err()
	})
	if err != nil {
		enrollmentProblem(w, err)
		return
	}
	if changed {
		s.audit(r.Context(), "requester.revoked", "revoked", auditFields{RequesterID: id, RequesterFingerprint: v.Fingerprint, ApproverFingerprint: c.PhoneID})
		for _, requestID := range expired {
			s.notify(requestID)
		}
	}
	writeJSON(w, 200, struct {
		V int `json:"v"`
	}{V: 1})
}

type enrollmentQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func requesterActive(ctx context.Context, db enrollmentQuery, id, fingerprint string) (bool, error) {
	var active bool
	err := db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM requester_enrollments WHERE id=? AND fingerprint=? AND state='approved')", id, fingerprint).Scan(&active)
	return active, err
}
