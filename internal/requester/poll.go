package requester

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"time"

	"github.com/joshpearce/roger/internal/api"
)

// WaitForDecision submits a validated request ID and retries the same body
// until the broker reports a decision or the caller cancels the attempt.
// The status is the requester CLI's established error category.
func WaitForDecision(ctx context.Context, call func(context.Context, string, string, []byte, any) error, id string, body []byte) (api.State, int, error) {
	var state api.State
	created := false
	backoff := 200 * time.Millisecond
	for {
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return state, 3, errors.New("request expired")
			}
			return state, 1, ctx.Err()
		}
		state = api.State{}
		var err error
		if created {
			err = call(ctx, http.MethodGet, "/v2/requests/"+id+"?wait=30", nil, &state)
		} else {
			err = call(ctx, http.MethodPost, "/v2/requests", body, &state)
		}
		if err == nil {
			if state.RequestID != id || state.V != 1 {
				return state, 5, errors.New("mismatched broker response")
			}
			if state.State != "pending" {
				return state, 0, nil
			}
			created = true
			backoff = 200 * time.Millisecond
			continue
		}
		var remote *BrokerError
		if errors.As(err, &remote) {
			switch remote.Status {
			case 400, 401, 403, 409:
				return state, 5, err
			case 404:
				created = false
			default:
				created = true
			}
		} else {
			// A lost create response may still have committed this request ID.
			created = true
		}
		var entropy [1]byte
		if _, err := rand.Read(entropy[:]); err != nil {
			return state, 1, err
		}
		timer := time.NewTimer(backoff + time.Duration(entropy[0])*time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
		backoff = min(backoff*2, 3*time.Second)
	}
}
