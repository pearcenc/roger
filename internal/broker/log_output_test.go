package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/joshpearce/roger/internal/api"
)

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestLogOutputBlockedFloodAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var stdout, stderr bytes.Buffer
		calls := 0
		w := newLogOutput(writerFunc(func(p []byte) (int, error) {
			calls++
			<-release
			return stdout.Write(p)
		}), &stderr)
		line := []byte("original line\n")
		start := time.Now()
		if _, err := w.Write(line); err == nil || time.Since(start) != logWriteWait {
			t.Fatal("blocked output did not time out at its bound", err)
		}
		copy(line, "mutated line!\n")
		for range 10000 {
			if _, err := w.Write([]byte("dropped\n")); err == nil {
				t.Fatal("accepted another line while output blocked")
			}
		}
		synctest.Wait()
		maxDiagnostics := 1 + int(time.Since(start)/logDiagnosticInterval)
		if calls != 1 || w.dropped != 10000 || w.timedOut != 1 || strings.Count(stderr.String(), "roger-broker:") > maxDiagnostics {
			t.Fatal("flood was not bounded", calls, w.dropped, stderr.String())
		}
		time.Sleep(logDiagnosticInterval)
		_, _ = w.Write([]byte("also dropped\n"))
		synctest.Wait()
		if !strings.Contains(stderr.String(), "failed=0 dropped=10001 timed_out=1") {
			t.Fatal("cumulative dropped-line count missing", stderr.String())
		}
		close(release)
		synctest.Wait()
		if _, err := w.Write([]byte("recovered\n")); err != nil {
			t.Fatal(err)
		}
		w.close(t.Context())
		if stdout.String() != "original line\nrecovered\n" {
			t.Fatal("in-flight line was aliased or dropped lines replayed", stdout.String())
		}
	})
}

func TestLogOutputErrorsAndSizeLimit(t *testing.T) {
	for _, scenario := range []string{"error", "short", "oversize"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var diagnostics bytes.Buffer
				calls := 0
				w := newLogOutput(writerFunc(func(p []byte) (int, error) {
					calls++
					if scenario == "short" {
						return len(p) - 1, nil
					}
					return 0, errors.New("NEVER LOG WRITER ERROR")
				}), &diagnostics)
				line := "NEVER LOG LINE"
				if scenario == "oversize" {
					line = strings.Repeat("x", logLineLimit+1)
				}
				if _, err := w.Write([]byte(line)); err == nil {
					t.Fatal("output failure ignored")
				}
				w.close(t.Context())
				if strings.Contains(diagnostics.String(), "NEVER LOG") || diagnostics.Len() > 200 || diagnostics.Len() == 0 {
					t.Fatal("diagnostics must be bounded and sanitized", diagnostics.String())
				}
				if scenario == "oversize" && calls != 0 {
					t.Fatal("oversized line reached sink")
				}
				if scenario != "oversize" && !strings.Contains(diagnostics.String(), "failed=1 dropped=0") {
					t.Fatal("write failure was not reported", diagnostics.String())
				}
			})
		})
	}
}

func TestLogOutputBlockedDiagnosticsAndShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		calls := 0
		w := newLogOutput(writerFunc(func(p []byte) (int, error) {
			<-release
			return len(p), nil
		}), writerFunc(func(p []byte) (int, error) {
			calls++
			<-release
			return len(p), nil
		}))
		for range 20 {
			_, _ = w.Write([]byte("line\n"))
			time.Sleep(logDiagnosticInterval)
		}
		synctest.Wait()
		if calls != 1 {
			t.Fatal("blocked stderr accumulated workers", calls)
		}
		ctx, cancel := context.WithTimeout(t.Context(), logWriteWait)
		defer cancel()
		start := time.Now()
		w.close(ctx)
		if time.Since(start) != logWriteWait {
			t.Fatal("shutdown did not honor deadline")
		}
		if _, err := w.Write([]byte("after close\n")); err == nil {
			t.Fatal("accepted write after shutdown")
		}
		close(release)
		synctest.Wait()
	})
}

func TestLogOutputFlushesFinalCounts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var stderr bytes.Buffer
		w := newLogOutput(writerFunc(func([]byte) (int, error) { return 0, io.ErrClosedPipe }), &stderr)
		for range 3 {
			_, _ = w.Write([]byte("failed line\n"))
		}
		synctest.Wait()
		if strings.Count(stderr.String(), "roger-broker:") != 1 {
			t.Fatal("short failure burst was not suppressed", stderr.String())
		}
		w.close(t.Context())
		if strings.Count(stderr.String(), "roger-broker:") != 2 || !strings.Contains(stderr.String(), "failed=3 dropped=0 timed_out=0") {
			t.Fatal("shutdown lost final cumulative counts", stderr.String())
		}
	})
}

func TestLogOutputShutdownFinishesPendingLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var stdout bytes.Buffer
		release := make(chan struct{})
		w := newLogOutput(writerFunc(func(p []byte) (int, error) {
			<-release
			return stdout.Write(p)
		}), io.Discard)
		_, _ = w.Write([]byte("pending line\n"))
		go func() {
			time.Sleep(logWriteWait / 2)
			close(release)
		}()
		ctx, cancel := context.WithTimeout(t.Context(), logWriteWait)
		defer cancel()
		start := time.Now()
		w.close(ctx)
		if time.Since(start) != logWriteWait/2 || stdout.String() != "pending line\n" {
			t.Fatal("shutdown did not finish in-flight line within grace period")
		}
	})
}

// FLT-003: loss of stdout must not affect the committed certificate or replay.
func TestCertificateSurvivesLogOutputFailure(t *testing.T) {
	for _, scenario := range []string{"error", "blocked"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			b := setupBroker(t)
			b.register(t)
			r := b.request(t, "a")
			requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, r)), 201)
			var diagnostics bytes.Buffer
			release := make(chan struct{})
			var once sync.Once
			t.Cleanup(func() { once.Do(func() { close(release) }) })
			server, err := newServer(b.config, b.server.registry, b.store, writerFunc(func(p []byte) (int, error) {
				if scenario == "blocked" {
					<-release
					return len(p), nil
				}
				return 0, errors.New("NEVER LOG ERROR")
			}), &diagnostics)
			if err != nil {
				t.Fatal(err)
			}
			server.now = b.clock.Load
			b.server = server
			cert := b.certificate(t, r, 42)
			decision := encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &cert})
			requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", decision), 200)
			// Restart with healthy output while the original sink remains blocked.
			restartBroker(t, b)
			b.server, err = New(b.config, server.registry, b.store, &b.logs)
			if err != nil {
				t.Fatal(err)
			}
			b.server.now = b.clock.Load
			requireCode(t, b.call(t, b.phone, "POST", "/v1/approvals/"+r.RequestID+"/result", decision), 200)
			response := b.call(t, b.requester, "GET", "/v1/requests/"+r.RequestID, nil)
			requireCode(t, response, 200)
			var state api.State
			if err := api.Decode(response.Body.Bytes(), &state); err != nil || state.State != "issued" || state.Certificate != cert || state.Serial != "42" {
				t.Fatal("logging failure damaged committed certificate", err, state.State)
			}
			if strings.Contains(b.logs.String(), `"event":"ssh.certificate.stored"`) {
				t.Fatal("replay reconstructed missing audit event")
			}
			once.Do(func() { close(release) })
			server.closeOutput()
			if !strings.Contains(diagnostics.String(), "log output unavailable") || strings.Contains(diagnostics.String(), "NEVER LOG") {
				t.Fatal("failure diagnostic missing or unsanitized", diagnostics.String())
			}
		})
	}
}

func TestConcurrentLoggingDoesNotQueueWriteWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		started := make(chan struct{})
		w := newLogOutput(writerFunc(func(p []byte) (int, error) {
			close(started)
			<-release
			return len(p), nil
		}), io.Discard)
		logger := slog.New(newLogHandler(w, slog.LevelInfo))
		go logger.Info("first")
		<-started
		var writers sync.WaitGroup
		start := time.Now()
		for range 1000 {
			writers.Go(func() { logger.With("id", "test").WithGroup("test").Info("dropped") })
		}
		writers.Wait()
		if time.Since(start) > 2*logWriteWait {
			t.Fatal("concurrent callers accumulated serialized waits")
		}
		if w.dropped != 1000 {
			t.Fatal("concurrent logs queued behind the handler", w.dropped)
		}
		close(release)
		synctest.Wait()
		w.close(t.Context())
	})
}

func TestConcurrentAuditLinesRemainOrdered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		s, err := newServer(Config{BrokerID: "test"}, Registry{}, nil, &stdout, &stderr)
		if err != nil {
			t.Fatal(err)
		}
		var writers sync.WaitGroup
		for range 100 {
			writers.Go(func() {
				s.audit(t.Context(), "test.event", "stored")
				s.logger.Info("operational")
			})
		}
		writers.Wait()
		s.closeOutput()
		decoder := json.NewDecoder(&stdout)
		sequence, lines := uint64(0), 0
		for decoder.More() {
			var record struct {
				Event     string `json:"event"`
				Sequence  string `json:"sequence"`
				ProcessID string `json:"processId"`
			}
			if err := decoder.Decode(&record); err != nil {
				t.Fatal("interleaved JSONL", err)
			}
			lines++
			if record.Event != "" {
				sequence++
				if record.Sequence != uintText(sequence) || record.ProcessID != s.processID {
					t.Fatal("audit sequence is not in emission order", record)
				}
			}
		}
		if sequence != 100 || lines != 200 || stderr.Len() != 0 {
			t.Fatal("healthy concurrent logging lost events", sequence, lines, stderr.String())
		}
	})
}
