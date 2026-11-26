package broker

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"github.com/joshpearce/roger/internal/wire"
)

// Maintenance retains terminal IDs/content for one day beyond validity. Expired
// signatures cannot create new records even after pruning. The hard row cap also
// bounds disk use when identities churn; admission fails closed at capacity.
func maintainAWSProposals(ctx context.Context, tx *sql.Tx, now uint64) error {
	if _, err := tx.ExecContext(ctx, "UPDATE aws_profile_proposals SET state='expired' WHERE state='pending' AND expires<=?", now); err != nil {
		return err
	}
	if now > 86400 {
		_, err := tx.ExecContext(ctx, "DELETE FROM aws_profile_proposals WHERE expires<?", now-86400)
		return err
	}
	return nil
}

// Authorization is re-read inside the transaction, serializing revocation with
// every mutation. All proposals use the installation's paired phone.
func awsProposalAuthor(ctx context.Context, tx *sql.Tx, author string) (enrolledRequester, error) {
	e, err := scanEnrollment(tx.QueryRowContext(ctx, "SELECT "+enrollmentColumns+" FROM requester_enrollments WHERE id=? AND state='approved' AND EXISTS (SELECT 1 FROM phones WHERE id=(SELECT default_phone_id FROM meta) AND revoked=0)", author))
	if errors.Is(err, sql.ErrNoRows) {
		return e, errForbidden
	}
	return e, err
}

func (s *Server) createAWSProposal(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.Enrollment == nil {
		enrollmentProblem(w, errForbidden)
		return
	}
	p, err := intents.ParseAWSProfileProposal(requestBody(r), s.config.AdvertisedOrigin)
	if err != nil {
		decodeProblem(w, err)
		return
	}
	if p.AuthorID != c.RequesterID {
		enrollmentProblem(w, errForbidden)
		return
	}
	// Canonical JSON retains the full envelope, including its signature. No
	// caller-supplied digest or key participates in verification or idempotency.
	body, err := json.Marshal(p)
	if err != nil {
		enrollmentProblem(w, err)
		return
	}
	var state string
	created := false
	err = s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		now := s.now()
		if err := maintainAWSProposals(r.Context(), tx, now); err != nil {
			return err
		}
		e, err := awsProposalAuthor(r.Context(), tx, p.AuthorID)
		if err != nil {
			return err
		}
		key, err := parseKey(e.PublicKey)
		if err != nil {
			return err
		}
		intent, err := intents.AWSProfileProposal(p, s.config.AdvertisedOrigin)
		if err != nil || !wire.VerifyApplicationSignature(key.Marshal(), intent.Message(), p.IntentSignature) {
			return errForbidden
		}
		var old []byte
		err = tx.QueryRowContext(r.Context(), "SELECT body,state FROM aws_profile_proposals WHERE id=?", p.ProposalID).Scan(&old, &state)
		if err == nil {
			if !bytes.Equal(old, body) {
				return errConflict
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if now >= p.ExpiresAt || (p.CreatedAt > now && p.CreatedAt-now > 90) {
			return errConflict
		}
		var pending, total, rate, retained int
		if err = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM aws_profile_proposals WHERE author_id=? AND state='pending'", p.AuthorID).Scan(&pending); err != nil {
			return err
		}
		if err = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM aws_profile_proposals WHERE state='pending'").Scan(&total); err != nil {
			return err
		}
		minute := uint64(0)
		if now > 60 {
			minute = now - 60
		}
		if err = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM aws_profile_proposals WHERE author_id=? AND received>?", p.AuthorID, minute).Scan(&rate); err != nil {
			return err
		}
		if err = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM aws_profile_proposals").Scan(&retained); err != nil {
			return err
		}
		if pending >= s.config.Limits.PendingPerRequester || total >= s.config.Limits.PendingTotal || rate >= s.config.Limits.CreatePerMinute || retained >= 10000 {
			return errRateLimited
		}
		phone, err := routedPhone(r.Context(), tx)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(r.Context(), "INSERT INTO aws_profile_proposals(id,author_id,phone_id,body,state,received,expires) VALUES (?,?,?,?,'pending',?,?)", p.ProposalID, p.AuthorID, phone, body, now, p.ExpiresAt)
		state = "pending"
		created = err == nil
		return err
	})
	if err != nil {
		enrollmentProblem(w, err)
		return
	}
	if created {
		s.audit(r.Context(), "aws.profile.proposed", state, auditFields{ProposalID: p.ProposalID, RequesterID: p.AuthorID})
	}
	status := 200
	if created {
		status = 201
	}
	writeJSON(w, status, api.AWSProposalState{V: 1, ProposalID: p.ProposalID, State: state, ExpiresAt: p.ExpiresAt})
}

func (s *Server) listAWSProposals(w http.ResponseWriter, r *http.Request) {
	if len(requestBody(r)) != 0 {
		problem(w, 400, "bad_request", "")
		return
	}
	c := identity(r)
	if c.PhoneID == "" {
		enrollmentProblem(w, errForbidden)
		return
	}
	rows, err := s.store.read.QueryContext(r.Context(), `SELECT p.id FROM aws_profile_proposals p
 JOIN requester_enrollments e ON e.id=p.author_id
 JOIN phones f ON f.id=p.phone_id
 WHERE p.phone_id=? AND f.revoked=0 AND e.state='approved'
 AND p.state='pending' AND p.expires>? ORDER BY p.received,p.id LIMIT 50`, c.PhoneID, s.now())
	if err != nil {
		enrollmentProblem(w, err)
		return
	}
	defer rows.Close()
	result := api.AWSProposalQueue{V: 1, Proposals: []string{}}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			enrollmentProblem(w, err)
			return
		}
		result.Proposals = append(result.Proposals, id)
	}
	if err = rows.Err(); err != nil {
		enrollmentProblem(w, err)
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) awsProposalStatus(w http.ResponseWriter, r *http.Request) {
	if !requestPattern.MatchString(r.PathValue("id")) || len(requestBody(r)) != 0 {
		problem(w, 400, "bad_request", "")
		return
	}
	c := identity(r)
	var author, phone, state string
	var body []byte
	var expires uint64
	err := s.store.read.QueryRowContext(r.Context(), `SELECT p.author_id,p.phone_id,p.state,p.body,p.expires
 FROM aws_profile_proposals p JOIN requester_enrollments e ON e.id=p.author_id JOIN phones f ON f.id=p.phone_id
 WHERE p.id=? AND e.state='approved' AND f.revoked=0`, r.PathValue("id")).Scan(&author, &phone, &state, &body, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		err = errForbidden
	}
	if err != nil {
		enrollmentProblem(w, err)
		return
	}
	if c.RequesterID != author && c.PhoneID != phone {
		enrollmentProblem(w, errForbidden)
		return
	}
	if state == "pending" && s.now() >= expires {
		state = "expired"
	}
	result := api.AWSProposalState{V: 1, ProposalID: r.PathValue("id"), State: state, ExpiresAt: expires}
	if c.PhoneID == phone {
		p, err := intents.ParseAWSProfileProposal(body, s.config.AdvertisedOrigin)
		if err != nil {
			enrollmentProblem(w, err)
			return
		}
		result.Proposal = &p
	}
	writeJSON(w, 200, result)
}

func (s *Server) decideAWSProposal(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.PhoneID == "" {
		enrollmentProblem(w, errForbidden)
		return
	}
	var d api.AWSProposalDecision
	if err := api.DecodeV1(requestBody(r), &d); err != nil {
		decodeProblem(w, err)
		return
	}
	if !requestPattern.MatchString(r.PathValue("id")) || (d.Decision != "accepted" && d.Decision != "denied") {
		problem(w, 400, "bad_request", "")
		return
	}
	decision, err := json.Marshal(d)
	if err != nil {
		enrollmentProblem(w, err)
		return
	}
	var result api.AWSProposalState
	changed := false
	err = s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		now := s.now()
		// Commit expiry even when a late acceptance is refused below.
		if err := maintainAWSProposals(r.Context(), tx, now); err != nil {
			return err
		}
		var author, phone string
		var old []byte
		result.V = 1
		result.ProposalID = r.PathValue("id")
		err := tx.QueryRowContext(r.Context(), "SELECT author_id,phone_id,state,expires,decision FROM aws_profile_proposals WHERE id=?", result.ProposalID).Scan(&author, &phone, &result.State, &result.ExpiresAt, &old)
		if errors.Is(err, sql.ErrNoRows) {
			return errForbidden
		}
		if err != nil {
			return err
		}
		if _, err := awsProposalAuthor(r.Context(), tx, author); err != nil {
			return err
		}
		if phone != c.PhoneID {
			return errForbidden
		}
		if result.State == "expired" {
			return nil
		}
		if result.State != "pending" {
			if !bytes.Equal(old, decision) {
				return errConflict
			}
			return nil
		}
		update, err := tx.ExecContext(r.Context(), "UPDATE aws_profile_proposals SET state=?,decision=? WHERE id=? AND state='pending'", d.Decision, decision, result.ProposalID)
		if err != nil {
			return err
		}
		count, err := update.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return errConflict
		}
		result.State = d.Decision
		changed = true
		return nil
	})
	if err != nil {
		enrollmentProblem(w, err)
		return
	}
	if result.State == "expired" {
		problem(w, 409, "conflict", "expired")
		return
	}
	if changed {
		if resultFault(w, r, "before-event") {
			return
		}
		s.audit(r.Context(), "aws.profile.decided", result.State, auditFields{ProposalID: result.ProposalID, ApproverFingerprint: c.PhoneID})
		if resultFault(w, r, "after-event") {
			return
		}
	}
	writeJSON(w, 200, result)
}
