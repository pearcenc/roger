package broker

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/sshcert"
	"golang.org/x/crypto/ssh"
)

func parseKey(text string) (ssh.PublicKey, error) { return api.ParsePublicKey(text) }
func validDecision(body []byte) (api.Decision, []byte, error) {
	var d api.Decision
	if err := api.DecodeV1(body, &d); err != nil {
		return d, nil, err
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(body, &members) != nil {
		return d, nil, errInvalid
	}
	switch d.Decision {
	case "approved":
		if d.Certificate == nil || members["denialCode"] != nil || members["denialReason"] != nil {
			return d, nil, errInvalid
		}
	case "denied":
		if members["certificate"] != nil || d.DenialCode == nil {
			return d, nil, errInvalid
		}
		switch *d.DenialCode {
		case "user_denied", "policy_rejected", "unknown_requester", "invalid_intent", "clock_skew", "unsupported":
		default:
			return d, nil, errInvalid
		}
		if members["denialReason"] != nil && (d.DenialReason == nil || !utf8.ValidString(*d.DenialReason) || len(*d.DenialReason) > 4096 || strings.TrimSpace(*d.DenialReason) == "") {
			return d, nil, errInvalid
		}
	default:
		return d, nil, errInvalid
	}
	canonical, err := json.Marshal(d)
	return d, canonical, err
}
func (s *Server) result(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	id := r.PathValue("id")
	if c.PhoneID == "" {
		problem(w, 403, "forbidden", "")
		return
	}
	if !requestPattern.MatchString(id) {
		problem(w, 400, "bad_request", "")
		return
	}
	decision, canonical, err := validDecision(requestBody(r))
	if err != nil {
		decodeProblem(w, err)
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
	if stored.PhoneID != c.PhoneID || !s.hostRoutedTo(r.Context(), stored.HostID, c.PhoneID) {
		problem(w, 404, "not_found", "")
		return
	}
	if stored.State != "pending" {
		if (stored.State == "issued" || stored.State == "denied") && bytes.Equal(stored.Decision, canonical) {
			writeJSON(w, 200, stateResponse(stored))
			return
		}
		problem(w, 409, "conflict", stored.State)
		return
	}
	if stored.Expires <= s.now() {
		if err = s.expire(r.Context(), s.now()); err != nil {
			problem(w, 500, "internal", "")
			return
		}
		problem(w, 409, "conflict", "expired")
		return
	}
	var certificate *ssh.Certificate
	if decision.Decision == "approved" {
		certificate, err = sshcert.ParseText(*decision.Certificate)
		var request api.CertificateRequest
		decodeErr := api.Decode(stored.Body, &request)
		leaf, keyErr := parseKey(request.PublicKey)
		if err != nil || decodeErr != nil || keyErr != nil || certificate.CertType != ssh.UserCert || !bytes.Equal(certificate.Key.Marshal(), leaf.Marshal()) || certificate.KeyId != "roger:"+id || ssh.FingerprintSHA256(certificate.SignatureKey) != c.CAFingerprint || certificate.ValidBefore <= s.now() {
			problem(w, 400, "bad_request", "")
			return
		}
	}
	changed := false
	err = s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		var state string
		var old []byte
		var expires uint64
		if err := tx.QueryRowContext(r.Context(), "SELECT state,decision,expires FROM requests WHERE id=?", id).Scan(&state, &old, &expires); err != nil {
			return err
		}
		if state != "pending" {
			if (state == "issued" || state == "denied") && bytes.Equal(old, canonical) {
				return nil
			}
			return errConflict
		}
		if expires <= s.now() {
			return errExpired
		}
		if certificate != nil && certificate.ValidBefore <= s.now() {
			return errInvalid
		}
		state = "denied"
		if certificate != nil {
			state = "issued"
		}
		result, err := tx.ExecContext(r.Context(), "UPDATE requests SET state=?,decision=?,decided=? WHERE id=? AND state='pending'", state, canonical, s.now(), id)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return errConflict
		}
		if certificate != nil {
			if _, err = tx.ExecContext(r.Context(), "INSERT INTO artifacts(request_id,certificate,ca_fingerprint,serial) VALUES (?,?,?,?)", id, *decision.Certificate, c.CAFingerprint, uintText(certificate.Serial)); err != nil {
				return err
			}
		}
		changed = true
		return nil
	})
	// An expiry discovered inside a transaction must be committed, not rolled back with an error.
	if errors.Is(err, errExpired) {
		if expiryErr := s.expire(r.Context(), s.now()); expiryErr != nil {
			problem(w, 500, "internal", "")
			return
		}
	}
	current, readErr := s.store.getRequest(r.Context(), id)
	if readErr != nil {
		problem(w, 500, "internal", "")
		return
	}
	if err != nil {
		if errors.Is(err, errConflict) || errors.Is(err, errExpired) {
			problem(w, 409, "conflict", current.State)
		} else if errors.Is(err, errInvalid) {
			problem(w, 400, "bad_request", "")
		} else {
			problem(w, 500, "internal", "")
		}
		return
	}
	if changed {
		s.notify(id)
		if resultFault(w, r, "before-event") {
			return
		}
		if certificate != nil {
			s.audit(r.Context(), "ssh.certificate.stored", "stored", auditFields{RequestID: id, RequesterID: stored.RequesterID, HostID: stored.HostID, ApproverFingerprint: c.PhoneID, CAFingerprint: c.CAFingerprint, Serial: uintText(certificate.Serial), LeafFingerprint: ssh.FingerprintSHA256(certificate.Key)})
		} else {
			s.audit(r.Context(), "request.denied", "denied", auditFields{RequestID: id, RequesterID: stored.RequesterID, HostID: stored.HostID, ApproverFingerprint: c.PhoneID, DenialCode: *decision.DenialCode})
		}
		if resultFault(w, r, "after-event") {
			return
		}
	}
	writeJSON(w, 200, stateResponse(current))
}

var errExpired = errors.New("expired")
