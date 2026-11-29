package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/rogercli"
	"golang.org/x/crypto/ssh"
)

func TestRequesterProcessChild(t *testing.T) {
	path := os.Getenv("ROGER_REQUESTER_CHILD")
	if path == "" {
		t.Skip("subprocess helper")
	}
	// Install only the local test server's certificate, preserving verification.
	cert, err := os.ReadFile(os.Getenv("ROGER_TEST_CA"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("test CA")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	http.DefaultTransport = transport
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	code := rogercli.Run(ctx, []string{"--config", path, "cert", "test-host", "--account", "agent", "--source", "192.0.2.9/32", "--out", os.Getenv("ROGER_TEST_OUT")}, os.Stdout, os.Stderr)
	stop()
	transport.CloseIdleConnections()
	os.Exit(code)
}

func TestRequesterProcessRecoveryAndSignals(t *testing.T) {
	for _, scenario := range []string{"lost-create-response", "SIGINT", "SIGTERM", "SIGHUP"} {
		t.Run(scenario, func(t *testing.T) {
			b := setupBroker(t)
			b.clock.Store(uint64(time.Now().Unix()))
			var mu sync.Mutex
			var created api.CertificateRequest
			var posts, gets int
			var methods []string
			reached := make(chan struct{}, 1)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v2/requests" && r.Method == "POST" {
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
						return
					}
					r.Body = io.NopCloser(bytes.NewReader(body))
					var request api.CertificateRequest
					if err := api.Decode(body, &request); err != nil {
						t.Error(err)
						return
					}
					b.server.ServeHTTP(w, r)
					mu.Lock()
					created = request
					posts++
					methods = append(methods, r.Method)
					mu.Unlock()
					// This uses a buffered response below when dropping the acknowledgment.
					select {
					case reached <- struct{}{}:
					default:
					}
					return
				}
				if strings.HasPrefix(r.URL.Path, "/v2/requests/") {
					mu.Lock()
					gets++
					methods = append(methods, r.Method)
					mu.Unlock()
					select {
					case reached <- struct{}{}:
					default:
					}
				}
				b.server.ServeHTTP(w, r)
			})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if scenario == "lost-create-response" && r.URL.Path == "/v2/requests" && r.Method == "POST" {
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, r)
					// A committed creation with no acknowledgment exercises the actual CLI
					// recovery loop through authenticated HTTPS, using the original ID.
					panic(http.ErrAbortHandler)
				}
				handler.ServeHTTP(w, r)
			}))
			defer server.Close()
			b.config.AdvertisedOrigin = server.URL
			b.server.config.AdvertisedOrigin = server.URL
			b.register(t)
			directory := t.TempDir()
			os.Chmod(directory, 0700)
			identity := filepath.Join(directory, "identity")
			block, err := ssh.MarshalPrivateKey(b.requester.ed, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(identity, pem.EncodeToMemory(block), 0600); err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(directory, "config.json")
			config := map[string]any{"brokerUrl": server.URL, "requesterId": "test-agent", "identityFile": identity, "sshTargets": map[string]any{"test-host": map[string]any{"address": "127.0.0.1", "port": 2222}}}
			if err := os.WriteFile(configPath, encoded(t, config), 0600); err != nil {
				t.Fatal(err)
			}
			caPath := filepath.Join(directory, "ca.pem")
			os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600)
			target := filepath.Join(directory, "export")
			command := exec.Command(os.Args[0], "-test.run=^TestRequesterProcessChild$")
			command.Env = append(os.Environ(), "ROGER_REQUESTER_CHILD="+configPath, "ROGER_TEST_CA="+caPath, "ROGER_TEST_OUT="+target)
			var stdout, stderr bytes.Buffer
			command.Stdout = &stdout
			command.Stderr = &stderr
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if command.ProcessState == nil {
					command.Process.Kill()
					command.Wait()
				}
			})
			select {
			case <-reached:
			case <-time.After(5 * time.Second):
				t.Fatal("requester never created request")
			}
			mu.Lock()
			request := created
			mu.Unlock()
			if request.RequestID == "" {
				t.Fatal("no committed request")
			}
			if scenario == "lost-create-response" {
				cert := b.certificate(t, request, 42)
				requireCode(t, b.call(t, b.phone, "POST", "/v2/approvals/"+request.RequestID+"/result", encoded(t, api.Decision{V: 1, Decision: "approved", Certificate: &cert})), 200)
			} else {
				sig := map[string]os.Signal{"SIGINT": os.Interrupt, "SIGTERM": syscall.SIGTERM, "SIGHUP": syscall.SIGHUP}[scenario]
				if err := command.Process.Signal(sig); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() { done <- command.Wait() }()
			select {
			case err := <-done:
				if scenario == "lost-create-response" && err != nil {
					t.Fatal(err, stderr.String())
				}
				if scenario != "lost-create-response" {
					exit, ok := err.(*exec.ExitError)
					if !ok || exit.ExitCode() != 1 {
						t.Fatal("unhandled signal", err, stderr.String())
					}
				}
			case <-time.After(5 * time.Second):
				command.Process.Kill()
				<-done
				t.Fatal("requester did not exit")
			}
			entries, err := os.ReadDir(filepath.Join(directory, "runtime"))
			if err != nil || len(entries) != 0 {
				t.Fatal("leaf not cleaned", entries, err)
			}
			mu.Lock()
			postCount, getCount := posts, gets
			sent := append([]string(nil), methods...)
			mu.Unlock()
			if postCount != 1 {
				t.Fatal("duplicate create", postCount)
			}
			stored, err := b.store.getRequest(t.Context(), request.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "lost-create-response" {
				if getCount == 0 || stored.State != "issued" {
					t.Fatal("no recovery", getCount, stored)
				}
				if _, err := os.Stat(filepath.Join(target, "identity")); err != nil {
					t.Fatal(err)
				}
			} else {
				if stored.State != "pending" {
					t.Fatal(stored)
				}
				for _, method := range sent {
					if method != "GET" && method != "POST" {
						t.Fatal("cancellation mutated broker", sent)
					}
				}
				b.clock.Store(request.ExpiresAt)
				if err := b.server.expire(t.Context(), b.clock.Load()); err != nil {
					t.Fatal(err)
				}
				stored, err = b.store.getRequest(t.Context(), request.RequestID)
				if err != nil || stored.State != "expired" {
					t.Fatal(err, stored)
				}
			}
		})
	}
}

func TestServiceShutdownCancelsLongPoll(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	r := b.request(t, "a")
	requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, r)), 201)
	b.server.config.configDigest = digest(encoded(t, b.config))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- b.server.serve(ctx, listener) }()
	req := b.signed(t, b.requester, "GET", "/v2/requests/"+r.RequestID+"?wait=30", nil)
	req.URL.Scheme = "http"
	req.URL.Host = listener.Addr().String()
	req.RequestURI = ""
	response := make(chan struct{})
	go func() {
		defer close(response)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		b.server.waitMu.Lock()
		count := len(b.server.waiters)
		b.server.waitMu.Unlock()
		if count > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("poll not active")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown waited for poll timeout")
	}
	select {
	case <-response:
	case <-time.After(time.Second):
		t.Fatal("poll connection not closed")
	}
	events := auditEvents(t, b.logs.String(), "config.loaded")
	if len(events) != 1 || events[0]["configDigest"] != b.server.config.configDigest {
		t.Fatal(events)
	}
	b.server.waitMu.Lock()
	defer b.server.waitMu.Unlock()
	if len(b.server.waiters) != 0 {
		t.Fatal("waiter leak")
	}
}
