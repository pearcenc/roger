package broker

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/joshpearce/roger/internal/api"
	"golang.org/x/crypto/ssh"
)

type enrolledRequester struct {
	api.Enrollment
	PhoneID  string
	Decision []byte
}

func scanEnrollment(row interface{ Scan(...any) error }) (enrolledRequester, error) {
	var e enrolledRequester
	var hosts []byte
	err := row.Scan(&e.ID, &e.Label, &e.PublicKey, &e.Fingerprint, &e.State, &e.PhoneID, &hosts, &e.Decision)
	e.V = 1
	e.Hosts = []string{}
	if err == nil && len(hosts) > 0 {
		err = json.Unmarshal(hosts, &e.Hosts)
	}
	return e, err
}

const enrollmentColumns = "id,label,public_key,fingerprint,state,phone_id,hosts,decision"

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
		var phone string
		rows, err := tx.QueryContext(r.Context(), "SELECT id FROM phones WHERE revoked=0 AND (?='' OR ca_fingerprint=?)", v.CAFingerprint, v.CAFingerprint)
		if err != nil {
			return err
		}
		count := 0
		for rows.Next() {
			if err = rows.Scan(&phone); err != nil {
				break
			}
			count++
		}
		rowErr := rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if rowErr != nil {
			return rowErr
		}
		if count != 1 {
			return errForbidden
		}
		var pending int
		if err = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM requester_enrollments WHERE state='pending'").Scan(&pending); err != nil {
			return err
		}
		if pending >= s.config.Limits.PendingTotal {
			return errRateLimited
		}
		_, err = tx.ExecContext(r.Context(), "INSERT INTO requester_enrollments(id,label,public_key,fingerprint,phone_id,body,state,hosts) VALUES (?,?,?,?,?,?,'pending','[]')", v.ID, v.Label, v.PublicKey, fp, phone, body)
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
	rows, err := s.store.read.QueryContext(r.Context(), "SELECT "+enrollmentColumns+" FROM requester_enrollments WHERE phone_id=? AND state='pending' ORDER BY id LIMIT 50", c.PhoneID)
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
	if d.Hosts == nil || (d.Decision != "approved" && d.Decision != "denied") || (d.Decision == "approved" && len(d.Hosts) == 0) || (d.Decision == "denied" && len(d.Hosts) != 0) {
		problem(w, 400, "bad_request", "")
		return
	}
	if !sort.StringsAreSorted(d.Hosts) {
		problem(w, 400, "bad_request", "")
		return
	}
	for i, h := range d.Hosts {
		_, ok := s.registry.Hosts[h]
		if !ok || !s.hostRoutedTo(r.Context(), h, c.PhoneID) || (i > 0 && h == d.Hosts[i-1]) {
			problem(w, 403, "forbidden", "")
			return
		}
	}
	var saved enrolledRequester
	changed := false
	err := s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		e, err := scanEnrollment(tx.QueryRowContext(r.Context(), "SELECT "+enrollmentColumns+" FROM requester_enrollments WHERE id=? AND phone_id=?", r.PathValue("id"), c.PhoneID))
		if errors.Is(err, sql.ErrNoRows) {
			return errForbidden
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
		hosts, err := json.Marshal(d.Hosts)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(r.Context(), "UPDATE requester_enrollments SET state=?,hosts=?,decision=? WHERE id=? AND state='pending'", d.Decision, hosts, body, e.ID)
		changed = err == nil
		e.State = d.Decision
		e.Hosts = d.Hosts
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

// Dynamic grants belong to their approving phone, even if host routing changes.
func (s *Server) dynamicHostAllowed(ctx context.Context, c caller, host string) bool {
	if c.Enrollment == nil {
		return true
	}
	return s.hostRoutedTo(ctx, host, c.Enrollment.PhoneID)
}
