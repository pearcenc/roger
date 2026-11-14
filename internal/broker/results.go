package broker

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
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
	if api.Decode(body, &d) != nil || d.V != 1 {
		return d, nil, errInvalid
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
		problem(w, 400, "bad_request", "")
		return
	}
	stored, err := s.store.getRequest(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) || stored.PhoneID != c.PhoneID || s.registry.Hosts[stored.HostID].CAFingerprint != c.CAFingerprint {
		problem(w, 404, "not_found", "")
		return
	}
	if err != nil {
		problem(w, 500, "internal", "")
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
		if err = s.store.expire(r.Context(), s.now()); err != nil {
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
		if err != nil || decodeErr != nil || keyErr != nil || certificate.CertType != ssh.UserCert || len(certificate.ValidPrincipals) != 1 || certificate.ValidPrincipals[0] != request.HostID+":"+request.Account || !bytes.Equal(certificate.Key.Marshal(), leaf.Marshal()) || certificate.KeyId != "roger:"+id || ssh.FingerprintSHA256(certificate.SignatureKey) != c.CAFingerprint || certificate.ValidBefore <= s.now() {
			s.audit(r.Context(), "request.result.invalid", "rejected", slog.String("requestId", id))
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
			if _, err := tx.ExecContext(r.Context(), "UPDATE requests SET state='expired',decided=? WHERE id=? AND state='pending'", s.now(), id); err != nil {
				return err
			}
			return errExpired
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
		_ = s.store.expire(r.Context(), s.now())
	}
	current, readErr := s.store.getRequest(r.Context(), id)
	if err != nil {
		if errors.Is(err, errConflict) || errors.Is(err, errExpired) {
			s.audit(r.Context(), "request.result.conflict", "conflict", slog.String("requestId", id))
			problem(w, 409, "conflict", current.State)
		} else {
			problem(w, 500, "internal", "")
		}
		return
	}
	if readErr != nil {
		problem(w, 500, "internal", "")
		return
	}
	if changed {
		if certificate != nil {
			s.audit(r.Context(), "ssh.certificate.stored", "stored", slog.String("requestId", id), slog.String("caFingerprint", c.CAFingerprint), slog.String("serial", uintText(certificate.Serial)), slog.String("leafFingerprint", ssh.FingerprintSHA256(certificate.Key)))
		} else {
			s.audit(r.Context(), "request.denied", "denied", slog.String("requestId", id), slog.String("denialCode", *decision.DenialCode))
		}
	}
	writeJSON(w, 200, stateResponse(current))
}

var errExpired = errors.New("expired")
