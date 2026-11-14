package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"
)

const (
	logWriteWait          = 100 * time.Millisecond
	logLineLimit          = 64 * 1024
	logDiagnosticInterval = 10 * time.Second
)

var errLogUnavailable = errors.New("log output unavailable")

// slog's JSON handler holds its own mutex during Write. Bound contention before
// entering it so concurrent callers cannot queue an unbounded number of waits.
type boundedLogHandler struct {
	slog.Handler
	gate   logGate
	output *logOutput
}

type logGate chan struct{}

func (g logGate) acquire() bool {
	select {
	case g <- struct{}{}:
		return true
	default:
	}
	timer := time.NewTimer(logWriteWait)
	defer timer.Stop()
	select {
	case g <- struct{}{}:
		return true
	case <-timer.C:
		return false
	}
}

func (g logGate) release() { <-g }

func newLogHandler(output *logOutput, level slog.Level) slog.Handler {
	return &boundedLogHandler{
		Handler: slog.NewJSONHandler(output, &slog.HandlerOptions{Level: level}),
		gate:    make(logGate, 1), output: output,
	}
}

func (h *boundedLogHandler) Handle(ctx context.Context, record slog.Record) error {
	if !h.gate.acquire() {
		h.output.report("dropped")
		return errLogUnavailable
	}
	defer h.gate.release()
	return h.Handler.Handle(ctx, record)
}

func (h *boundedLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &boundedLogHandler{Handler: h.Handler.WithAttrs(attrs), gate: h.gate, output: h.output}
}

func (h *boundedLogHandler) WithGroup(name string) slog.Handler {
	return &boundedLogHandler{Handler: h.Handler.WithGroup(name), gate: h.gate, output: h.output}
}

// lineSink owns at most one copied line and one in-flight Write. An arbitrary
// io.Writer cannot be canceled: a stuck writer retains that one goroutine until
// it returns (or the process exits), but never accumulates workers or a queue.
// No lock is held while calling the supplied writer.
type lineSink struct {
	mu     sync.Mutex
	out    io.Writer
	active *lineWrite
	closed bool
}

type lineWrite struct {
	done chan struct{}
	err  error // Published by closing done; readers never consume another waiter's error.
}

// start returns either the submitted write or the write currently occupying the
// sink. Callers may wait for the latter within their own fixed deadline.
func (s *lineSink) start(line []byte) (submitted, busy *lineWrite) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(line) > logLineLimit {
		return nil, nil
	}
	if s.active != nil {
		return nil, s.active
	}
	line = append([]byte(nil), line...)
	write := &lineWrite{done: make(chan struct{})}
	s.active = write
	go func() {
		n, err := s.out.Write(line)
		if err == nil && n != len(line) {
			err = io.ErrShortWrite
		}
		s.mu.Lock()
		s.active = nil
		write.err = err
		close(write.done)
		s.mu.Unlock()
	}()
	return write, nil
}

func (s *lineSink) close(ctx context.Context) {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.wait(ctx)
}

func (s *lineSink) wait(ctx context.Context) {
	s.mu.Lock()
	done := s.active
	s.mu.Unlock()
	if done != nil {
		select {
		case <-done.done:
		case <-ctx.Done():
		}
	}
}

// logOutput serializes audit and operational lines, bounds each caller's wait,
// and reports cumulative loss counters at most once per diagnostic interval.
// Neither error text nor line contents are copied into diagnostics.
type logOutput struct {
	stdout, stderr            lineSink
	mu                        sync.Mutex
	lastDiagnostic            time.Time
	failed, dropped, timedOut uint64
	dirty                     bool
}

func newLogOutput(stdout, stderr io.Writer) *logOutput {
	return &logOutput{stdout: lineSink{out: stdout}, stderr: lineSink{out: stderr}}
}

func (w *logOutput) Write(line []byte) (int, error) {
	timer := time.NewTimer(logWriteWait)
	defer timer.Stop()
	for {
		write, busy := w.stdout.start(line)
		if write == nil {
			if busy != nil {
				select {
				case <-busy.done:
					// Check the deadline before competing for the now-free sink.
					select {
					case <-timer.C:
					default:
						continue
					}
				case <-timer.C:
				}
			}
			w.report("dropped")
			return 0, errLogUnavailable
		}
		select {
		case <-write.done:
			if write.err != nil {
				w.report("failed")
				return 0, errLogUnavailable
			}
			return len(line), nil
		case <-timer.C:
			// This line may still reach stdout later; do not count it as dropped.
			w.report("timeout")
			return 0, errLogUnavailable
		}
	}
}

func (w *logOutput) report(category string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch category {
	case "failed":
		w.failed++
		w.dirty = true
	case "dropped":
		w.dropped++
		w.dirty = true
	case "timeout":
		w.timedOut++
		w.dirty = true
	}
	now := time.Now()
	if !w.dirty || (category != "flush" && !w.lastDiagnostic.IsZero() && now.Sub(w.lastDiagnostic) < logDiagnosticInterval) {
		return
	}
	line := fmt.Appendf(nil, "roger-broker: log output unavailable; failed=%d dropped=%d timed_out=%d (cumulative)\n", w.failed, w.dropped, w.timedOut)
	if submitted, _ := w.stderr.start(line); submitted != nil {
		w.lastDiagnostic = now
		w.dirty = false
	}
}

func (w *logOutput) close(ctx context.Context) {
	w.stdout.close(ctx)
	// Make one final attempt at updated loss counts, even for a short burst that
	// ended within the diagnostic interval. A stuck stderr still cannot hold up
	// shutdown beyond the same deadline or accumulate another writer.
	w.stderr.wait(ctx)
	w.report("flush")
	w.stderr.close(ctx)
}
