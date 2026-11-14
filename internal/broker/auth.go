package broker

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strconv"

	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

type caller struct {
	RequesterID, PhoneID, CAFingerprint string
	Requester                           requester
	Enrollment                          *enrolledRequester
}
type callerKey struct{}

var authPattern = regexp.MustCompile(`^Roger1 key="(SHA256:[A-Za-z0-9+/]{43})", ts="(0|[1-9][0-9]*)", sig="([A-Za-z0-9+/]{86}==)"$`)

func parseAuth(header string) (string, uint64, []byte, error) {
	parts := authPattern.FindStringSubmatch(header)
	if parts == nil {
		return "", 0, nil, errInvalid
	}
	ts, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil {
		return "", 0, nil, errInvalid
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(parts[3])
	if err != nil || len(signature) != 64 {
		return "", 0, nil, errInvalid
	}
	return parts[1], ts, signature, nil
}
func (s *Server) authenticate(ctx context.Context, r *http.Request, body []byte, registrationKey ssh.PublicKey) (caller, error) {
	fingerprint, ts, signature, err := parseAuth(r.Header.Get("Authorization"))
	if err != nil || len(r.Header.Values("Authorization")) != 1 {
		return caller{}, errInvalid
	}
	now := s.now()
	if (ts > now && ts-now > 90) || (now > ts && now-ts > 90) {
		return caller{}, errInvalid
	}
	var blob []byte
	identity := caller{}
	if registrationKey != nil {
		if ssh.FingerprintSHA256(registrationKey) != fingerprint {
			return caller{}, errInvalid
		}
		blob = registrationKey.Marshal()
		identity.PhoneID = fingerprint
	} else if key := s.registry.Keys[fingerprint]; key != nil {
		blob = key.Marshal()
		for id, requester := range s.registry.Requesters {
			parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(requester.PublicKey))
			if err == nil && ssh.FingerprintSHA256(parsed) == fingerprint {
				identity.RequesterID = id
				identity.Requester = requester
				break
			}
		}
	} else if enrolled, err := s.store.enrollment(ctx, fingerprint); err == nil {
		key, err := parseKey(enrolled.PublicKey)
		if err != nil {
			return caller{}, errInvalid
		}
		blob = key.Marshal()
		identity.RequesterID = enrolled.ID
		identity.Enrollment = &enrolled
		identity.Requester = requester{ID: enrolled.ID, PublicKey: enrolled.PublicKey}
		for _, host := range enrolled.Hosts {
			identity.Requester.Access = append(identity.Requester.Access, access{Host: host})
		}
	} else {
		transport, ca, _, err := s.store.phone(ctx, fingerprint)
		if err != nil {
			return caller{}, errInvalid
		}
		blob = transport
		identity.PhoneID = fingerprint
		identity.CAFingerprint = ca
	}
	message, err := wire.HTTPAuthMessage(wire.HTTPAuthFields{Audience: s.config.AdvertisedOrigin, Key: fingerprint, Method: r.Method, Target: r.URL.RequestURI(), TS: ts, Body: body})
	if err != nil || !wire.VerifyApplicationSignature(blob, message, signature) {
		return caller{}, errors.New("unauthenticated")
	}
	return identity, nil
}
