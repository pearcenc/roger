package broker

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/apns"
)

type pushSender interface {
	Send(context.Context, apns.Notification) apns.Outcome
}
type pushRegistration struct {
	V           int    `json:"v"`
	Token       string `json:"token"`
	Environment string `json:"environment"`
	Topic       string `json:"topic"`
}

func (pushRegistration) String() string         { return "[push registration redacted]" }
func (p pushRegistration) LogValue() slog.Value { return slog.StringValue(p.String()) }

func (s *Server) pushToken(w http.ResponseWriter, r *http.Request) {
	c := identity(r)
	if c.PhoneID == "" {
		problem(w, 403, "forbidden", "")
		return
	}
	var token pushRegistration
	if err := api.DecodeV1(requestBody(r), &token); err != nil {
		decodeProblem(w, err)
		return
	}
	if !apns.ValidToken(token.Token, token.Environment, token.Topic) {
		problem(w, 400, "bad_request", "")
		return
	}
	token.Token = strings.ToLower(token.Token)
	err := s.store.transaction(r.Context(), func(tx *sql.Tx) error {
		var active int
		if err := tx.QueryRowContext(r.Context(), "SELECT count(*) FROM phones WHERE id=? AND revoked=0", c.PhoneID).Scan(&active); err != nil {
			return err
		}
		if active != 1 {
			return errForbidden
		}
		_, err := tx.ExecContext(r.Context(), `INSERT INTO push_tokens(phone_id,token,environment,topic) VALUES (?,?,?,?)
   ON CONFLICT(phone_id) DO UPDATE SET token=excluded.token,environment=excluded.environment,topic=excluded.topic,valid=1,generation=push_tokens.generation+1`, c.PhoneID, token.Token, token.Environment, token.Topic)
		return err
	})
	if err != nil {
		enrollmentProblem(w, err)
		return
	}
	writeJSON(w, 200, struct {
		V int `json:"v"`
	}{1})
}
func (s *Server) schedulePush(id string) {
	if s.pushSender == nil {
		return
	}
	select {
	case s.pushQueue <- id:
	default:
		s.logger.Warn("push queue full")
	}
}
func (s *Server) runPushes(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-s.pushQueue:
			s.sendPush(ctx, id)
		}
	}
}
func (s *Server) sendPush(ctx context.Context, id string) {
	ctx, stop := context.WithTimeout(ctx, 35*time.Second)
	defer stop()
	request, err := s.store.getRequest(ctx, id)
	if err != nil || request.State != "pending" || request.Expires <= s.now() || !s.requestRoutedTo(ctx, request) {
		return
	}
	n := apns.Notification{RequestID: id, Expires: request.Expires}
	var generation int64
	// Durable admission enforces the five-second collapse window across processes.
	err = s.store.transaction(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT token,environment,topic,generation FROM push_tokens
   WHERE phone_id=? AND valid=1 AND next_push_at<=?`, request.PhoneID, s.now()).Scan(&n.Token, &n.Environment, &n.Topic, &generation); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE push_tokens SET next_push_at=? WHERE phone_id=?", s.now()+5, request.PhoneID)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return
	}
	if err != nil {
		s.logger.Warn("push state unavailable")
		return
	}
	now := s.now()
	if request.Expires <= now {
		return
	}
	remaining := time.Duration(request.Expires-now) * time.Second
	if remaining <= 0 {
		return
	}
	sendCtx, cancel := context.WithTimeout(ctx, min(remaining, 35*time.Second))
	defer cancel()
	for attempt := 0; attempt < 3; attempt++ {
		var active int
		if sendCtx.Err() != nil || s.now() >= request.Expires {
			return
		}
		// Recheck generation, revocation and request state before every attempt.
		if err := s.store.read.QueryRowContext(sendCtx, `SELECT count(*) FROM push_tokens t JOIN phones p ON p.id=t.phone_id
   JOIN requests r ON r.phone_id=p.id WHERE r.id=? AND r.state='pending' AND p.revoked=0
   AND t.valid=1 AND t.generation=?`, id, generation).Scan(&active); err != nil || active != 1 {
			return
		}
		if !s.requestRoutedTo(sendCtx, request) {
			return
		}
		outcome := s.pushSender.Send(sendCtx, n)
		s.logger.Info("push result", "requestId", id, "outcome", outcome.Code, "attempt", attempt+1)
		if outcome.Invalid {
			if _, err := s.store.write.ExecContext(sendCtx, "UPDATE push_tokens SET valid=0 WHERE phone_id=? AND generation=?", request.PhoneID, generation); err != nil {
				s.logger.Warn("push invalidation failed")
			}
		}
		if !outcome.Retryable || attempt == 2 {
			return
		}
		timer := time.NewTimer(time.Second * time.Duration(1<<attempt))
		select {
		case <-sendCtx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (s *Server) requestRoutedTo(ctx context.Context, request storedRequest) bool {
	if !strings.HasPrefix(request.HostID, awsTargetPrefix) {
		return s.hostRoutedTo(ctx, request.HostID, request.PhoneID)
	}
	var active int
	err := s.store.read.QueryRowContext(ctx, `SELECT count(*) FROM requester_enrollments e JOIN phones p ON p.id=e.phone_id
 WHERE e.id=? AND e.state='approved' AND e.phone_id=? AND p.revoked=0`, request.RequesterID, request.PhoneID).Scan(&active)
	return err == nil && active == 1
}

// loadPushProvider reads the private key once without making a network call.
func loadPushProvider(config Config) (*apns.Client, error) {
	if !config.APNS.Enabled {
		return nil, nil
	}
	key, err := boundedFile(config.APNS.KeyFile, true)
	if err != nil {
		return nil, errors.New("cannot read private APNs keyFile")
	}
	defer clear(key)
	return apns.New(config.APNS.TeamID, config.APNS.KeyID, key)
}
