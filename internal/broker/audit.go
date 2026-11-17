package broker

import (
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// auditFields is the complete allowlist. Request bodies, notes, labels, provider
// errors and credentials have no field and cannot be passed to the emitter.
type auditFields struct {
	ProposalID, RequestID, RequesterID, HostID                                string
	ApproverFingerprint, CAFingerprint, LeafFingerprint, RequesterFingerprint string
	ItemID, SealedDigest, Serial, DenialCode, ConfigDigest                    string
	Suppressed                                                                *uint64
	CatalogDigest                                                             string
	ItemCount                                                                 *uint64
}

func auditAttrs(details ...auditFields) []slog.Attr {
	var attrs []slog.Attr
	for _, f := range details {
		for _, field := range []struct{ key, value string }{
			{"proposalId", f.ProposalID}, {"requestId", f.RequestID}, {"requesterId", f.RequesterID}, {"hostId", f.HostID},
			{"approverFingerprint", f.ApproverFingerprint}, {"caFingerprint", f.CAFingerprint},
			{"leafFingerprint", f.LeafFingerprint}, {"requesterFingerprint", f.RequesterFingerprint},
			{"itemId", f.ItemID}, {"sealedResultDigest", f.SealedDigest}, {"serial", f.Serial}, {"denialCode", f.DenialCode}, {"configDigest", f.ConfigDigest},
			{"catalogDigest", f.CatalogDigest},
		} {
			// Stable IDs and fingerprints are far smaller than this bound. Even an
			// accidental unvalidated caller cannot allocate an unbounded log record.
			if field.value != "" {
				value := field.value
				if len(value) > 256 {
					value = value[:256]
				}
				attrs = append(attrs, slog.String(field.key, value))
			}
		}
		if f.Suppressed != nil {
			attrs = append(attrs, slog.Uint64("suppressed", *f.Suppressed))
		}
		if f.ItemCount != nil {
			attrs = append(attrs, slog.Uint64("itemCount", *f.ItemCount))
		}
	}
	return attrs
}

type rejectionWindow struct {
	until      time.Time
	suppressed uint64
}
type rejectionLimiter struct {
	sync.Mutex
	windows map[string]rejectionWindow
}

// Limits use monotonic time, independent of request timestamps. Expired entries
// are reclaimed; a full table fails closed for new keys, bounding memory even
// when a large number of enrolled requesters flood the broker.
func (l *rejectionLimiter) allow(key string) (bool, uint64) {
	l.Lock()
	defer l.Unlock()
	now := time.Now()
	if l.windows == nil {
		l.windows = make(map[string]rejectionWindow)
	}
	old, exists := l.windows[key]
	if exists && now.Before(old.until) {
		old.suppressed++
		l.windows[key] = old
		return false, 0
	}
	if !exists && len(l.windows) >= 1024 {
		for k, v := range l.windows {
			if !now.Before(v.until) {
				delete(l.windows, k)
			}
		}
		if len(l.windows) >= 1024 {
			return false, 0
		}
	}
	l.windows[key] = rejectionWindow{until: now.Add(10 * time.Second)}
	return true, old.suppressed
}

type auditResponse struct {
	http.ResponseWriter
	status int
	caller caller
}

func (w *auditResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
		w.ResponseWriter.WriteHeader(status)
	}
}
func (w *auditResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(body)
}
func (w *auditResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) auditRejection(r *http.Request, observed *auditResponse) {
	status := observed.status
	if status < 400 || status >= 500 {
		return
	}
	c := identity(r)
	if c.RequesterID == "" && c.PhoneID == "" {
		c = observed.caller
	}
	f := auditFields{RequesterID: c.RequesterID, ApproverFingerprint: c.PhoneID}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/approvals/"), "/result")
	if requestPattern.MatchString(id) {
		f.RequestID = id
	}
	event := ""
	switch {
	case status == 401:
		event = "auth.failed"
	case r.Method == "POST" && r.URL.Path == "/v1/phones":
		event = "phone.registration.rejected"
	case status == 429:
		event = "ratelimit.rejected"
	case status == 403:
		event = "authz.denied"
	case strings.HasPrefix(r.URL.Path, "/v1/approvals/") && strings.HasSuffix(r.URL.Path, "/result"):
		if status == 409 {
			event = "request.result.conflict"
		} else if status == 400 {
			event = "request.result.invalid"
		}
	}
	if event == "" {
		return
	}
	// Bounded event families have independent windows. Auth failures share one
	// global key; rate rejections are keyed only by authenticated requester IDs.
	key := event
	if event == "ratelimit.rejected" {
		key += ":" + c.RequesterID
	}
	if event == "auth.failed" || event == "ratelimit.rejected" {
		ok, count := s.rejections.allow(key)
		if !ok {
			return
		}
		f.Suppressed = &count
	}
	outcome := "rejected"
	if event == "auth.failed" {
		outcome = "unauthenticated"
	}
	if event == "authz.denied" {
		outcome = "forbidden"
	}
	if event == "request.result.conflict" {
		outcome = "conflict"
	}
	s.audit(r.Context(), event, outcome, f)
}
