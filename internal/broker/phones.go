package broker

import (
	"bytes"
	"database/sql"
	"errors"
	"net/http"
	"unicode/utf8"

	"github.com/joshpearce/roger/internal/api"
	"golang.org/x/crypto/ssh"
)

var errConflict = errors.New("conflict")
var errForbidden = errors.New("forbidden")

func (s *Server) registerBody(w http.ResponseWriter, r *http.Request, body []byte) {
	var registration api.Registration
	if err := api.DecodeV1(body, &registration); err != nil {
		decodeProblem(w, err)
		return
	}
	if !utf8.ValidString(registration.DeviceLabel) || len(registration.DeviceLabel) > 256 {
		problem(w, 400, "bad_request", "")
		return
	}
	transport, err := api.ParsePublicKey(registration.TransportKey)
	if err != nil || transport.Type() != ssh.KeyAlgoECDSA256 {
		problem(w, 400, "bad_request", "")
		return
	}
	ca, err := api.ParsePublicKey(registration.CAKey)
	if err != nil || ca.Type() != ssh.KeyAlgoECDSA256 || bytes.Equal(ca.Marshal(), transport.Marshal()) {
		problem(w, 400, "bad_request", "")
		return
	}
	caller, err := s.authenticate(r.Context(), r, body, transport)
	if err != nil {
		problem(w, 401, "unauthenticated", "")
		return
	}
	if observed, ok := w.(*auditResponse); ok {
		observed.caller = caller
	}
	fingerprint := ssh.FingerprintSHA256(ca)
	created := false
	err = s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		var existing, existingID []byte
		err := tx.QueryRowContext(r.Context(), "SELECT registration,id FROM phones WHERE id=? OR ca_fingerprint=?", caller.PhoneID, fingerprint).Scan(&existing, &existingID)
		if err == nil {
			if !bytes.Equal(existing, body) || string(existingID) != caller.PhoneID {
				return errConflict
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var closed bool
		if err = tx.QueryRowContext(r.Context(), "SELECT bootstrap_closed FROM meta").Scan(&closed); err != nil {
			return err
		}
		if closed {
			return errForbidden
		}
		if _, err = tx.ExecContext(r.Context(), "INSERT INTO phones(id,transport_key,ca_fingerprint,ca_key,registration) VALUES (?,?,?,?,?)", caller.PhoneID, transport.Marshal(), fingerprint, ca.Marshal(), body); err != nil {
			return err
		}
		created = true
		_, err = tx.ExecContext(r.Context(), "UPDATE meta SET bootstrap_closed=1,default_phone_id=?", caller.PhoneID)
		return err
	})
	if err != nil {
		if errors.Is(err, errConflict) {
			problem(w, 409, "conflict", "")
		} else if errors.Is(err, errForbidden) {
			problem(w, 403, "forbidden", "")
		} else {
			problem(w, 500, "internal", "")
		}
		return
	}
	if created {
		s.audit(r.Context(), "phone.registered", "registered", auditFields{ApproverFingerprint: caller.PhoneID, CAFingerprint: fingerprint})
	}
	if err = s.store.saveCA(s.config.StateDir, fingerprint, string(ssh.MarshalAuthorizedKey(ca))); err != nil {
		problem(w, 500, "internal", "")
		return
	}
	writeJSON(w, 200, api.Phone{V: 1, PhoneID: caller.PhoneID, CAFingerprint: fingerprint})
}
func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.PhoneID == "" {
		problem(w, 403, "forbidden", "")
		return
	}
	configured := s.pushSender != nil
	writeJSON(w, 200, api.Phone{V: 1, PhoneID: c.PhoneID, CAFingerprint: c.CAFingerprint, ServerTime: s.now(), PushConfigured: &configured})
}

func (s *Server) authority(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.Enrollment == nil {
		problem(w, 403, "forbidden", "")
		return
	}
	var fingerprint string
	err := s.store.read.QueryRowContext(r.Context(), `SELECT p.ca_fingerprint
		FROM phones p WHERE p.id=(SELECT default_phone_id FROM meta) AND p.revoked=0
		AND EXISTS (SELECT 1 FROM requester_enrollments WHERE fingerprint=? AND state='approved')`, c.Enrollment.Fingerprint).Scan(&fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		problem(w, 403, "forbidden", "")
		return
	}
	if err != nil {
		problem(w, 500, "internal", "")
		return
	}
	writeJSON(w, 200, api.Authority{V: 1, CAFingerprint: fingerprint})
}
