package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/apns"
)

type Server struct {
	pushSender  pushSender
	pushQueue   chan string
	config      Config
	registry    Registry
	store       *Store
	routes      *http.ServeMux
	logger      *slog.Logger
	auditLogger *slog.Logger
	output      *logOutput
	auditGate   logGate
	processID   string
	sequence    uint64
	rejections  rejectionLimiter
	waitMu      sync.Mutex
	waiters     map[string]*requestWaiters
	now         func() uint64
}

func New(config Config, registry Registry, store *Store, output io.Writer) (*Server, error) {
	return newServer(config, registry, store, output, os.Stderr)
}

func newServer(config Config, registry Registry, store *Store, output, diagnostics io.Writer) (*Server, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	writer := newLogOutput(output, diagnostics)
	level := slog.LevelInfo
	switch config.Log.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	s := &Server{config: config, registry: registry, store: store, output: writer, auditGate: make(logGate, 1),
		logger:      slog.New(newLogHandler(writer, level)),
		auditLogger: slog.New(newLogHandler(writer, slog.LevelInfo)), processID: hex.EncodeToString(id[:]), now: func() uint64 { return uint64(time.Now().Unix()) }}

	provider, err := loadPushProvider(config)
	if err != nil {
		return nil, err
	}
	if provider != nil {
		s.pushSender = provider
	}
	s.pushQueue = make(chan string, 100)
	s.routes = http.NewServeMux()
	s.routes.HandleFunc("GET /healthz", s.health)
	s.routes.HandleFunc("POST /v1/phones", s.register)
	s.routes.HandleFunc("GET /v1/phones/me", s.me)
	s.routes.HandleFunc("PUT /v1/phones/me/push-token", s.pushToken)
	s.routes.HandleFunc("GET /v1/hosts", s.hosts)
	s.routes.HandleFunc("PUT /v1/catalogs/{host}", s.publishCatalog)
	s.routes.HandleFunc("GET /v1/catalogs/{host}", s.readCatalog)
	s.routes.HandleFunc("GET /v1/catalogs/{host}/status", s.catalogStatus)
	s.routes.HandleFunc("DELETE /v1/catalogs/{host}", s.removeCatalog)
	s.routes.HandleFunc("GET /v1/requesters/me", s.requesterMe)
	s.routes.HandleFunc("GET /v1/enrollments", s.enrollments)
	s.routes.HandleFunc("POST /v1/enrollments/{id}/result", s.decideEnrollment)
	s.routes.HandleFunc("POST /v1/aws/profile-proposals", s.createAWSProposal)
	s.routes.HandleFunc("GET /v1/aws/profile-proposals", s.listAWSProposals)
	s.routes.HandleFunc("GET /v1/aws/profile-proposals/{id}", s.awsProposalStatus)
	s.routes.HandleFunc("POST /v1/aws/profile-proposals/{id}/decision", s.decideAWSProposal)
	s.routes.HandleFunc("POST /v1/aws/requests", s.createAWSRequest)
	s.routes.HandleFunc("GET /v1/aws/requests/{id}", s.awsRequestStatus)
	s.routes.HandleFunc("GET /v1/aws/approvals", s.awsApprovals)
	s.routes.HandleFunc("GET /v1/aws/approvals/{id}", s.awsApproval)
	s.routes.HandleFunc("POST /v1/aws/approvals/{id}/result", s.decideAWSRequest)
	s.routes.HandleFunc("POST /v1/requests", s.create)
	s.routes.HandleFunc("GET /v1/requests/{id}", s.get)
	s.routes.HandleFunc("GET /v1/approvals", s.approvals)
	s.routes.HandleFunc("GET /v1/approvals/{id}", s.approval)
	s.routes.HandleFunc("POST /v1/approvals/{id}/result", s.result)
	s.routes.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { problem(w, 404, "not_found", "") })
	return s, nil
}
func (s *Server) audit(ctx context.Context, event, outcome string, details ...auditFields) {
	if !s.auditGate.acquire() {
		s.output.report("dropped")
		return
	}
	defer s.auditGate.release()
	s.sequence++
	fields := []slog.Attr{slog.Int("schemaVersion", 1), slog.String("processId", s.processID), slog.String("sequence", uintText(s.sequence)), slog.String("timestamp", time.Now().UTC().Format(time.RFC3339Nano)), slog.String("brokerId", s.config.BrokerID), slog.String("event", event), slog.String("outcome", outcome)}
	s.auditLogger.LogAttrs(ctx, slog.LevelInfo, "audit", append(fields, auditAttrs(details...)...)...)
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func problem(w http.ResponseWriter, status int, code, state string) {
	writeJSON(w, status, api.Error{Error: api.ErrorDetail{Code: code, Message: code, State: state}})
}
func decodeProblem(w http.ResponseWriter, err error) {
	code := "bad_request"
	if errors.Is(err, api.ErrUnknownField) {
		code = "unknown_field"
	}
	if errors.Is(err, api.ErrUnsupportedVersion) {
		code = "unsupported_version"
	}
	problem(w, 400, code, "")
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	observed := &auditResponse{ResponseWriter: w}
	w = observed
	defer func() { s.auditRejection(r, observed) }()
	if r.URL.User != nil || r.URL.ForceQuery || (r.URL.RawQuery != "" && !(r.Method == http.MethodGet &&
		(strings.HasPrefix(r.URL.Path, "/v1/requests/") || strings.HasPrefix(r.URL.Path, "/v1/aws/requests/")))) {
		problem(w, 400, "bad_request", "")
		return
	}
	if r.URL.Path != path.Clean(r.URL.Path) || r.URL.EscapedPath() != r.URL.Path {
		problem(w, 400, "bad_request", "")
		return
	}
	defer func() {
		if caught := recover(); caught != nil {
			if caught == http.ErrAbortHandler {
				panic(caught)
			}
			s.logger.Error("request panic")
			problem(w, 500, "internal", "")
		}
	}()
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
		s.routes.ServeHTTP(w, r)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	if err != nil {
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			problem(w, 413, "payload_too_large", "")
		} else {
			problem(w, 400, "bad_request", "")
		}
		return
	}
	if r.URL.Path == "/v1/phones" && r.Method == http.MethodPost {
		s.registerBody(w, r, body)
		return
	}
	if r.URL.Path == "/v1/requesters" && r.Method == http.MethodPost {
		s.registerRequester(w, r, body)
		return
	}
	identity, err := s.authenticate(r.Context(), r, body, nil)
	if err != nil {
		problem(w, 401, "unauthenticated", "")
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), callerKey{}, identity))
	if identity.Enrollment != nil && identity.Enrollment.State != "approved" && !(r.Method == http.MethodGet && r.URL.Path == "/v1/requesters/me") {
		problem(w, 403, "enrollment_required", "")
		return
	}
	ctx := r.Context()
	ctx = context.WithValue(ctx, bodyKey{}, body)
	r = r.WithContext(ctx)
	s.routes.ServeHTTP(w, r)
}

type bodyKey struct{}

func requestBody(r *http.Request) []byte {
	body, _ := r.Context().Value(bodyKey{}).([]byte)
	return body
}
func identity(r *http.Request) caller { c, _ := r.Context().Value(callerKey{}).(caller); return c }
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	var value int
	status := "ok"
	if s.store.read.QueryRowContext(r.Context(), "SELECT 1").Scan(&value) != nil {
		status = "degraded"
	}
	writeJSON(w, 200, struct {
		Status string `json:"status"`
	}{status})
}
func (s *Server) register(w http.ResponseWriter, r *http.Request) { problem(w, 400, "bad_request", "") }
func (s *Server) Serve(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.config.Listen)
	if err != nil {
		return err
	}
	return s.serve(ctx, listener)
}

func (s *Server) serve(ctx context.Context, listener net.Listener) error {
	defer s.closeOutput()
	workerCtx, stopWorker := context.WithCancel(ctx)
	var workers sync.WaitGroup
	if s.pushSender != nil {
		workers.Go(func() { s.runPushes(workerCtx) })
	}
	defer func() {
		stopWorker()
		workers.Wait()
		if provider, ok := s.pushSender.(*apns.Client); ok {
			provider.Close()
		}
	}()
	server := &http.Server{BaseContext: func(net.Listener) context.Context { return workerCtx }, Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192}
	s.audit(ctx, "config.loaded", "loaded", auditFields{ConfigDigest: s.registry.ManifestDigest})
	serveError := make(chan error, 1)
	go func() { serveError <- server.Serve(listener) }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case err := <-serveError:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-ticker.C:
			if err := s.expire(ctx, s.now()); err != nil {
				s.logger.Error("expiry maintenance failed")
			}
		case <-ctx.Done():
			stopWorker() // Cancel long polls before waiting for HTTP handlers.
			shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err := server.Shutdown(shutdown)
			cancel()
			if err != nil {
				_ = server.Close()
			}
			<-serveError
			return err
		}
	}
}

func (s *Server) closeOutput() {
	ctx, cancel := context.WithTimeout(context.Background(), logWriteWait)
	defer cancel()
	s.output.close(ctx)
}

func executableSafe() error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (owner.Uid != 0 && owner.Uid != uint32(os.Getuid())) || info.Mode().Perm()&0022 != 0 {
		return errors.New("executable must not be writable by group or other")
	}
	return nil
}
