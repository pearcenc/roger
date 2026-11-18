package broker

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"github.com/joshpearce/roger/internal/wire"
)

const awsTargetPrefix = "aws:"

func (s *Server) createAWSRequest(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.RequesterID == "" || c.Enrollment == nil {
		problem(w, 403, "forbidden", "")
		return
	}
	body := requestBody(r)
	request, err := intents.ParseAWS(body, s.config.AdvertisedOrigin)
	if err != nil {
		decodeProblem(w, err)
		return
	}
	intent, err := intents.AWS(request, s.config.AdvertisedOrigin)
	key, keyErr := parseKey(c.Requester.PublicKey)
	if err != nil || keyErr != nil || request.RequesterID != c.RequesterID ||
		!wire.VerifyApplicationSignature(key.Marshal(), intent.Message(), request.IntentSignature) {
		problem(w, 400, "bad_request", "")
		return
	}
	if err = s.expire(r.Context(), s.now()); err != nil {
		problem(w, 500, "internal", "")
		return
	}
	if stored, lookup := s.store.getRequest(r.Context(), request.RequestID); lookup == nil {
		if !bytes.Equal(stored.Body, body) || stored.HostID != awsTargetPrefix+request.ProfileID {
			problem(w, 409, "conflict", stored.State)
			return
		}
		writeJSON(w, 200, s.stateResponse(stored))
		return
	} else if !errors.Is(lookup, sql.ErrNoRows) {
		problem(w, 500, "internal", "")
		return
	}
	now := s.now()
	if request.ExpiresAt <= now || request.CreatedAt > now+90 || now > request.CreatedAt+90 {
		problem(w, 400, "bad_request", "")
		return
	}
	created := false
	err = s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		var existing []byte
		err := tx.QueryRowContext(r.Context(), "SELECT body FROM requests WHERE id=?", request.RequestID).Scan(&existing)
		if err == nil {
			if !bytes.Equal(existing, body) {
				return errConflict
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var phone string
		err = tx.QueryRowContext(r.Context(), `SELECT e.phone_id FROM requester_enrollments e
 JOIN phones p ON p.id=e.phone_id WHERE e.id=? AND e.state='approved' AND p.revoked=0`, c.RequesterID).Scan(&phone)
		if errors.Is(err, sql.ErrNoRows) {
			return errForbidden
		}
		if err != nil {
			return err
		}
		var pending, total, rate int
		if err = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM requests WHERE requester_id=? AND state='pending' AND expires>?", c.RequesterID, now).Scan(&pending); err != nil {
			return err
		}
		if err = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM requests WHERE state='pending' AND expires>?", now).Scan(&total); err != nil {
			return err
		}
		minute := uint64(0)
		if now >= 60 {
			minute = now - 60
		}
		if err = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM requests WHERE requester_id=? AND created>?", c.RequesterID, minute).Scan(&rate); err != nil {
			return err
		}
		if pending >= s.config.Limits.PendingPerRequester || total >= s.config.Limits.PendingTotal || rate >= s.config.Limits.CreatePerMinute {
			return errRateLimited
		}
		_, err = tx.ExecContext(r.Context(), `INSERT INTO requests(id,requester_id,host_id,phone_id,body,state,created,expires)
 VALUES (?,?,?,?,?,'pending',?,?)`, request.RequestID, c.RequesterID, awsTargetPrefix+request.ProfileID,
			phone, body, request.CreatedAt, request.ExpiresAt)
		created = err == nil
		return err
	})
	if err != nil {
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
		return
	}
	stored, err := s.store.getRequest(r.Context(), request.RequestID)
	if err != nil {
		problem(w, 500, "internal", "")
		return
	}
	status := 200
	if created {
		status = 201
		s.audit(r.Context(), "aws.request.created", "created", auditFields{RequestID: request.RequestID, RequesterID: request.RequesterID, HostID: request.ProfileID})
		s.schedulePush(request.RequestID)
	}
	writeJSON(w, status, s.stateResponse(stored))
}

func (s *Server) awsRequestStatus(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	id := r.PathValue("id")
	if c.RequesterID == "" || !requestPattern.MatchString(id) {
		problem(w, 403, "forbidden", "")
		return
	}
	wait, err := parseAWSWait(r.URL.RawQuery)
	if err != nil {
		problem(w, 400, "bad_request", "")
		return
	}
	wake, unsubscribe := s.subscribe(id)
	defer unsubscribe()
	deadline := time.NewTimer(time.Duration(wait) * time.Second)
	defer deadline.Stop()
	for {
		if err := s.expire(r.Context(), s.now()); err != nil {
			problem(w, 500, "internal", "")
			return
		}
		stored, err := s.store.getRequest(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (stored.RequesterID != c.RequesterID || !strings.HasPrefix(stored.HostID, awsTargetPrefix)) {
			problem(w, 404, "not_found", "")
			return
		}
		if err != nil {
			problem(w, 500, "internal", "")
			return
		}
		if stored.State != "pending" || wait == 0 {
			writeJSON(w, 200, s.stateResponse(stored))
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-deadline.C:
			wait = 0
		case <-wake:
			unsubscribe()
			wake, unsubscribe = s.subscribe(id)
		}
	}
}

func parseAWSWait(raw string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	query, err := url.ParseQuery(raw)
	if err != nil || len(query) != 1 || len(query["wait"]) != 1 {
		return 0, errInvalid
	}
	value, err := strconv.Atoi(query["wait"][0])
	if err != nil || value < 0 || value > 30 {
		return 0, errInvalid
	}
	return value, nil
}

func (s *Server) awsApprovals(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.PhoneID == "" {
		problem(w, 403, "forbidden", "")
		return
	}
	if err := s.expire(r.Context(), s.now()); err != nil {
		problem(w, 500, "internal", "")
		return
	}
	rows, err := s.store.read.QueryContext(r.Context(), `SELECT id,created,expires FROM requests
 WHERE phone_id=? AND state='pending' AND host_id LIKE 'aws:%' ORDER BY created,id LIMIT 50`, c.PhoneID)
	if err != nil {
		problem(w, 500, "internal", "")
		return
	}
	defer rows.Close()
	result := api.Approvals{V: 1, ServerTime: s.now(), Approvals: []api.ApprovalSummary{}}
	for rows.Next() {
		var item api.ApprovalSummary
		if rows.Scan(&item.RequestID, &item.CreatedAt, &item.ExpiresAt) != nil {
			problem(w, 500, "internal", "")
			return
		}
		result.Approvals = append(result.Approvals, item)
	}
	if rows.Err() != nil {
		problem(w, 500, "internal", "")
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) awsApproval(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	id := r.PathValue("id")
	if c.PhoneID == "" || !requestPattern.MatchString(id) {
		problem(w, 403, "forbidden", "")
		return
	}
	stored, err := s.store.getRequest(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (stored.PhoneID != c.PhoneID || !strings.HasPrefix(stored.HostID, awsTargetPrefix)) {
		problem(w, 404, "not_found", "")
		return
	}
	if err != nil {
		problem(w, 500, "internal", "")
		return
	}
	var request api.AWSRequest
	if api.DecodeV1(stored.Body, &request) != nil {
		problem(w, 500, "internal", "")
		return
	}
	writeJSON(w, 200, api.AWSApproval{V: 1, ServerTime: s.now(), State: stored.State, Request: request})
}

func (s *Server) decideAWSRequest(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	id := r.PathValue("id")
	if c.PhoneID == "" || !requestPattern.MatchString(id) {
		problem(w, 403, "forbidden", "")
		return
	}
	decision, canonical, sealed, err := validAWSDecision(requestBody(r))
	if err != nil {
		decodeProblem(w, err)
		return
	}
	stored, err := s.store.getRequest(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (stored.PhoneID != c.PhoneID || !strings.HasPrefix(stored.HostID, awsTargetPrefix)) {
		problem(w, 404, "not_found", "")
		return
	}
	if err != nil {
		problem(w, 500, "internal", "")
		return
	}
	if err = s.expire(r.Context(), s.now()); err != nil {
		problem(w, 500, "internal", "")
		return
	}
	stored, err = s.store.getRequest(r.Context(), id)
	if err != nil {
		problem(w, 500, "internal", "")
		return
	}
	if len(sealed) > 0 {
		canonical = []byte(digest(canonical))
	}
	if stored.State != "pending" {
		if (stored.State == "released" || stored.State == "denied") && bytes.Equal(stored.Decision, canonical) {
			writeJSON(w, 200, s.stateResponse(stored))
			return
		}
		problem(w, 409, "conflict", stored.State)
		return
	}
	changed := false
	err = s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		var state, phone, requester string
		var old []byte
		var expires uint64
		if err := tx.QueryRowContext(r.Context(), "SELECT state,decision,expires,phone_id,requester_id FROM requests WHERE id=?", id).Scan(&state, &old, &expires, &phone, &requester); err != nil {
			return err
		}
		if state != "pending" {
			if (state == "released" || state == "denied") && bytes.Equal(old, canonical) {
				return nil
			}
			return errConflict
		}
		if expires <= s.now() {
			return errExpired
		}
		var active int
		if err := tx.QueryRowContext(r.Context(), `SELECT count(*) FROM requester_enrollments e JOIN phones p ON p.id=e.phone_id
 WHERE e.id=? AND e.state='approved' AND e.phone_id=? AND p.revoked=0`, requester, phone).Scan(&active); err != nil {
			return err
		}
		if active != 1 || phone != c.PhoneID {
			return errForbidden
		}
		state = "denied"
		if len(sealed) > 0 {
			state = "released"
		}
		result, err := tx.ExecContext(r.Context(), "UPDATE requests SET state=?,decision=?,decided=? WHERE id=? AND state='pending'", state, canonical, s.now(), id)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return errConflict
		}
		if len(sealed) > 0 {
			if _, err = tx.ExecContext(r.Context(), "INSERT INTO artifacts(request_id,sealed,sealed_digest) VALUES (?,?,?)", id, sealed, digest(sealed)); err != nil {
				return err
			}
		}
		changed = true
		return nil
	})
	if errors.Is(err, errExpired) {
		_ = s.expire(r.Context(), s.now())
	}
	current, readErr := s.store.getRequest(r.Context(), id)
	if readErr != nil {
		problem(w, 500, "internal", "")
		return
	}
	if err != nil {
		switch {
		case errors.Is(err, errConflict), errors.Is(err, errExpired):
			problem(w, 409, "conflict", current.State)
		case errors.Is(err, errForbidden):
			problem(w, 403, "forbidden", "")
		default:
			problem(w, 500, "internal", "")
		}
		return
	}
	if changed {
		s.notify(id)
		if len(sealed) > 0 {
			s.audit(r.Context(), "aws.result.stored", "stored", auditFields{RequestID: id, RequesterID: stored.RequesterID, HostID: strings.TrimPrefix(stored.HostID, awsTargetPrefix), ApproverFingerprint: c.PhoneID, SealedDigest: digest(sealed)})
		} else {
			s.audit(r.Context(), "aws.request.denied", "denied", auditFields{RequestID: id, RequesterID: stored.RequesterID, HostID: strings.TrimPrefix(stored.HostID, awsTargetPrefix), ApproverFingerprint: c.PhoneID, DenialCode: *decision.DenialCode})
		}
	}
	writeJSON(w, 200, s.stateResponse(current))
}

func validAWSDecision(body []byte) (api.Decision, []byte, []byte, error) {
	var decision api.Decision
	if err := api.DecodeV1(body, &decision); err != nil {
		return decision, nil, nil, err
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(body, &members) != nil {
		return decision, nil, nil, errInvalid
	}
	var sealed []byte
	switch decision.Decision {
	case "approved":
		if decision.SealedResult == nil || members["certificate"] != nil || members["denialCode"] != nil || members["denialReason"] != nil {
			return decision, nil, nil, errInvalid
		}
		var err error
		sealed, err = base64.StdEncoding.Strict().DecodeString(*decision.SealedResult)
		if err != nil || len(sealed) < 49 || len(sealed) > 32816 || base64.StdEncoding.EncodeToString(sealed) != *decision.SealedResult {
			return decision, nil, nil, errInvalid
		}
	case "denied":
		if members["sealedResult"] != nil || members["certificate"] != nil || decision.DenialCode == nil {
			return decision, nil, nil, errInvalid
		}
		switch *decision.DenialCode {
		case "user_denied", "policy_rejected", "unknown_requester", "invalid_intent", "clock_skew", "unsupported", "provider_error":
		default:
			return decision, nil, nil, errInvalid
		}
	default:
		return decision, nil, nil, errInvalid
	}
	canonical, err := json.Marshal(decision)
	return decision, canonical, sealed, err
}
