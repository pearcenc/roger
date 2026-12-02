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

func uintText(value uint64) string { return strconv.FormatUint(value, 10) }
func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.RequesterID == "" {
		problem(w, 403, "forbidden", "")
		return
	}
	body := requestBody(r)
	request, message, signature, itemID, err := s.requestIntent(body)
	if err != nil {
		decodeProblem(w, err)
		return
	}
	key, keyErr := parseKey(c.Enrollment.PublicKey)
	if keyErr != nil || request.RequesterID != c.RequesterID || key == nil || !wire.VerifyApplicationSignature(key.Marshal(), message, signature) {
		problem(w, 400, "bad_request", "")
		return
	}
	if err = s.expire(r.Context(), s.now()); err != nil {
		problem(w, 500, "internal", "")
		return
	}
	existing, lookupErr := s.store.getRequest(r.Context(), request.RequestID)
	if lookupErr == nil {
		if !bytes.Equal(existing.Body, body) {
			problem(w, 409, "conflict", "")
			return
		}
		s.writeRequesterState(w, r, 200, existing)
		return
	}
	if !errors.Is(lookupErr, sql.ErrNoRows) {
		problem(w, 500, "internal", "")
		return
	}
	now := s.now()
	if request.ExpiresAt <= now || (request.CreatedAt > now && request.CreatedAt-now > 90) || (now > request.CreatedAt && now-request.CreatedAt > 90) {
		problem(w, 400, "bad_request", "")
		return
	}
	created := false
	err = s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		active, err := requesterActive(r.Context(), tx, c.RequesterID, c.Enrollment.Fingerprint)
		if err != nil {
			return err
		}
		if !active {
			return errForbidden
		}
		var existing []byte
		err = tx.QueryRowContext(r.Context(), "SELECT body FROM requests WHERE id=?", request.RequestID).Scan(&existing)
		if err == nil {
			if !bytes.Equal(existing, body) {
				return errConflict
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		// The paired phone is the only destination for every enrollment.
		phone, err := routedPhone(r.Context(), tx)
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
		_, err = tx.ExecContext(r.Context(), "INSERT INTO requests(id,requester_id,host_id,phone_id,body,state,created,expires) VALUES (?,?,?,?,?,'pending',?,?)", request.RequestID, c.RequesterID, request.HostID, phone, body, request.CreatedAt, request.ExpiresAt)
		created = err == nil
		return err
	})
	if err != nil {
		if errors.Is(err, errConflict) {
			problem(w, 409, "conflict", "")
		} else if errors.Is(err, errForbidden) {
			problem(w, 403, "forbidden", "")
		} else if errors.Is(err, errRateLimited) {
			w.Header().Set("Retry-After", "5")
			problem(w, 429, "rate_limited", "")
		} else {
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
		fields := auditFields{RequestID: request.RequestID, RequesterID: request.RequesterID, HostID: request.HostID, ItemID: itemID}
		if request.Operation == api.SudoOperation {
			fields.Operation = api.SudoOperation
		}
		s.audit(r.Context(), "request.created", "created", fields)
		if request.Operation != api.VaultDirectoryOperation {
			s.schedulePush(request.RequestID)
		}
	}
	s.writeRequesterState(w, r, status, stored)
}

// The common fields used for queue management, after kind-specific decoding.
type requestMetadata struct {
	RequestID, RequesterID, HostID, Operation string
	CreatedAt, ExpiresAt                      uint64
}

// The operation selects the strict schema and its signature domain.
func (s *Server) requestIntent(body []byte) (requestMetadata, []byte, []byte, string, error) {
	var header struct {
		Operation string `json:"operation"`
	}
	if json.Unmarshal(body, &header) != nil {
		return requestMetadata{}, nil, nil, "", errInvalid
	}
	if header.Operation == api.SudoOperation {
		var r api.SudoRequest
		if err := api.DecodeV1(body, &r); err != nil {
			return requestMetadata{}, nil, nil, "", err
		}
		intent, err := intents.Sudo(r, s.config.AdvertisedOrigin)
		if err != nil {
			return requestMetadata{}, nil, nil, "", err
		}
		common := requestMetadata{RequestID: r.RequestID, RequesterID: r.RequesterID, HostID: r.HostID,
			CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Operation: r.Operation}
		return common, intent.Message(), r.IntentSignature, "", nil
	}
	if header.Operation == api.VaultDirectoryOperation || header.Operation == api.VaultListOperation || header.Operation == api.VaultReadOperation {
		var r api.SecretRequest
		if err := api.DecodeV1(body, &r); err != nil {
			return requestMetadata{}, nil, nil, "", err
		}
		if r.Operation != r.ExpectedOperation() {
			return requestMetadata{}, nil, nil, "", errInvalid
		}
		intent, err := intents.Secret(r, s.config.AdvertisedOrigin)
		if err != nil {
			return requestMetadata{}, nil, nil, "", err
		}
		common := requestMetadata{RequestID: r.RequestID, RequesterID: r.RequesterID,
			CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, HostID: r.HostID, Operation: r.Operation}
		item := ""
		if r.ItemID != nil {
			item = *r.ItemID
		}
		return common, intent.Message(), r.IntentSignature, item, nil
	}
	if header.Operation != api.SSHOperation {
		return requestMetadata{}, nil, nil, "", errInvalid
	}
	var r api.CertificateRequest
	if err := api.DecodeV1(body, &r); err != nil {
		return requestMetadata{}, nil, nil, "", err
	}
	intent, err := intents.Certificate(r, s.config.AdvertisedOrigin)
	if err != nil {
		return requestMetadata{}, nil, nil, "", err
	}
	common := requestMetadata{RequestID: r.RequestID, RequesterID: r.RequesterID, HostID: r.HostID,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Operation: r.Operation}
	return common, intent.Message(), r.IntentSignature, "", nil
}

var errRateLimited = errors.New("rate_limited")

func (s *Server) stateResponse(r storedRequest) api.State {
	response := api.State{V: 1, RequestID: r.ID, State: r.State, CreatedAt: r.Created, ExpiresAt: r.Expires, Certificate: r.Certificate.String, CAFingerprint: r.CAFingerprint.String, Serial: r.Serial.String}
	if len(r.Sealed) > 0 && r.Expires > s.now() {
		response.SealedResult = base64.StdEncoding.EncodeToString(r.Sealed)
	}
	if r.Decided.Valid {
		response.DecidedAt = uint64(r.Decided.Int64)
	}
	if len(r.Decision) > 0 {
		var decision api.Decision
		if json.Unmarshal(r.Decision, &decision) == nil {
			if decision.DenialCode != nil {
				response.DenialCode = *decision.DenialCode
			}
			response.DenialReason = decision.DenialReason
		}
	}
	return response
}
func (s *Server) writeRequesterState(w http.ResponseWriter, r *http.Request, status int, stored storedRequest) {
	c := identity(r)
	if c.Enrollment == nil || stored.RequesterID != c.RequesterID {
		problem(w, 404, "not_found", "")
		return
	}
	active, err := requesterActive(r.Context(), s.store.read, c.RequesterID, c.Enrollment.Fingerprint)
	if err != nil {
		problem(w, 500, "internal", "")
		return
	}
	if !active {
		problem(w, 403, "enrollment_required", "")
		return
	}
	writeJSON(w, status, s.stateResponse(stored))
}

func (s *Server) get(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	id := r.PathValue("id")
	if c.RequesterID == "" {
		problem(w, 403, "forbidden", "")
		return
	}
	if !requestPattern.MatchString(id) {
		problem(w, 400, "bad_request", "")
		return
	}
	wait := 0
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		problem(w, 400, "bad_request", "")
		return
	}
	if len(query) > 1 || (len(query) == 1 && !query.Has("wait")) {
		problem(w, 400, "bad_request", "")
		return
	}
	if query.Has("wait") {
		values := query["wait"]
		if len(values) != 1 {
			problem(w, 400, "bad_request", "")
			return
		}
		parsed, err := strconv.Atoi(values[0])
		if err != nil || parsed < 0 || parsed > 30 {
			problem(w, 400, "bad_request", "")
			return
		}
		wait = parsed
	}
	wake, unsubscribe := s.subscribe(id)
	defer func() { unsubscribe() }()
	deadline := time.NewTimer(time.Duration(wait) * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := s.expire(r.Context(), s.now()); err != nil {
			problem(w, 500, "internal", "")
			return
		}
		stored, err := s.store.getRequest(r.Context(), id)
		if errors.Is(err, sql.ErrNoRows) {
			problem(w, 404, "not_found", "")
			return
		}
		if err != nil {
			problem(w, 500, "internal", "")
			return
		}
		if stored.RequesterID != c.RequesterID {
			problem(w, 404, "not_found", "")
			return
		}
		if stored.State != "pending" || wait == 0 {
			s.writeRequesterState(w, r, 200, stored)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-deadline.C:
			wait = 0
		case <-wake:
			// Subscribe again before the next database read.
			unsubscribe()
			wake, unsubscribe = s.subscribe(id)
		case <-ticker.C:
		}
	}
}
func (s *Server) approvals(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.PhoneID == "" {
		problem(w, 403, "forbidden", "")
		return
	}
	if err := s.expire(r.Context(), s.now()); err != nil {
		problem(w, 500, "internal", "")
		return
	}
	rows, err := s.store.read.QueryContext(r.Context(), "SELECT id,host_id,created,expires FROM requests WHERE phone_id=? AND state='pending' AND host_id NOT LIKE 'aws:%' ORDER BY created,id LIMIT 50", c.PhoneID)
	if err != nil {
		problem(w, 500, "internal", "")
		return
	}
	defer rows.Close()
	response := api.Approvals{V: 1, ServerTime: s.now(), Approvals: []api.ApprovalSummary{}}
	for rows.Next() {
		var entry api.ApprovalSummary
		var host string
		if rows.Scan(&entry.RequestID, &host, &entry.CreatedAt, &entry.ExpiresAt) != nil {
			problem(w, 500, "internal", "")
			return
		}
		response.Approvals = append(response.Approvals, entry)
	}
	if rows.Err() != nil {
		problem(w, 500, "internal", "")
		return
	}
	writeJSON(w, 200, response)
}
func (s *Server) approval(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.PhoneID == "" {
		problem(w, 403, "forbidden", "")
		return
	}
	id := r.PathValue("id")
	if !requestPattern.MatchString(id) {
		problem(w, 400, "bad_request", "")
		return
	}
	if s.expire(r.Context(), s.now()) != nil {
		problem(w, 500, "internal", "")
		return
	}
	stored, err := s.store.getRequest(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		problem(w, 404, "not_found", "")
		return
	}
	if err != nil {
		problem(w, 500, "internal", "")
		return
	}
	if stored.PhoneID != c.PhoneID || strings.HasPrefix(stored.HostID, awsTargetPrefix) {
		problem(w, 404, "not_found", "")
		return
	}
	writeJSON(w, 200, api.Approval{V: 1, ServerTime: s.now(), State: stored.State, Request: stored.Body})
}
