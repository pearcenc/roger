//go:build faultinject

package broker

import (
	"bytes"
	"encoding/json"
	"golang.org/x/crypto/ssh"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joshpearce/roger/internal/api"
)

type faultInput struct {
	Config                Config
	Target, Authorization string
	Body                  []byte
}

// A separate OS process owns the handler and is abruptly exited inside the
// result path. The parent never closes the child's SQLite connections for it.
func TestFaultChild(t *testing.T) {
	if os.Getenv("ROGER_FAULT_CHILD") != "1" {
		t.Skip("subprocess helper")
	}
	var input faultInput
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		t.Fatal(err)
	}
	store, err := Open(t.Context(), input.Config.StateDir, input.Config.BrokerID)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := registryFromConfig(input.Config)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(input.Config, registry, store, os.Stdout)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() uint64 { return 1000 }
	server := httptest.NewServer(s)
	req, err := http.NewRequest("POST", server.URL+input.Target, bytes.NewReader(input.Body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", input.Authorization)
	resp, err := server.Client().Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("fault response was not dropped")
	}
	server.Close()
	s.closeOutput()
	store.Close()
}

func TestResultProcessFaultRecovery(t *testing.T) {
	for _, decision := range []string{"approved", "denied"} {
		for _, action := range []string{"crash", "drop"} {
			for _, point := range []string{"before-event", "after-event"} {
				t.Run(decision+"/"+action+"/"+point, func(t *testing.T) {
					b := setupBroker(t)
					b.register(t)
					request := b.request(t, "a")
					requireCode(t, b.call(t, b.requester, "POST", "/v1/requests", encoded(t, request)), 201)
					d := api.Decision{V: 1, Decision: decision}
					event := "request.denied"
					if decision == "approved" {
						certificate := b.certificate(t, request, 42)
						d.Certificate = &certificate
						event = "ssh.certificate.stored"
					} else {
						code, note := "user_denied", "subprocess\n拒否 note"
						d.DenialCode = &code
						d.DenialReason = &note
					}
					body := encoded(t, d)
					target := "/v1/approvals/" + request.RequestID + "/result"
					req := b.signed(t, b.phone, "POST", target, body)
					command := exec.Command(os.Args[0], "-test.run=^TestFaultChild$")
					command.Env = append(os.Environ(), "ROGER_FAULT_CHILD=1", "ROGER_FAULT=result-"+action+"-"+point)
					command.Stdin = bytes.NewReader(encoded(t, faultInput{b.config, target, req.Header.Get("Authorization"), body}))
					var output, diagnostics bytes.Buffer
					command.Stdout = &output
					command.Stderr = &diagnostics
					err := command.Run()
					if action == "crash" {
						if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 86 {
							t.Fatalf("crash: %v %s", err, &diagnostics)
						}
					} else if err != nil {
						t.Fatalf("drop: %v %s", err, &diagnostics)
					}
					count := strings.Count(output.String(), `"event":"`+event+`"`)
					want := 0
					if point == "after-event" {
						want = 1
					}
					if count != want {
						t.Fatalf("events=%d want %d: %s", count, want, &output)
					}
					if err := b.store.Close(); err != nil {
						t.Fatal(err)
					}
					b.store, err = Open(t.Context(), b.config.StateDir, b.config.BrokerID)
					if err != nil {
						t.Fatal(err)
					}
					b.logs.Reset()
					b.server, err = New(b.config, b.server.registry, b.store, &b.logs)
					if err != nil {
						t.Fatal(err)
					}
					b.server.now = b.clock.Load
					for range 2 {
						requireCode(t, b.call(t, b.phone, "POST", target, body), 200)
					}
					response := b.call(t, b.requester, "GET", "/v1/requests/"+request.RequestID, nil)
					requireCode(t, response, 200)
					var state api.State
					if err := api.Decode(response.Body.Bytes(), &state); err != nil {
						t.Fatal(err)
					}
					var artifacts int
					if err := b.store.read.QueryRow("SELECT count(*) FROM artifacts").Scan(&artifacts); err != nil {
						t.Fatal(err)
					}
					if decision == "approved" {
						if artifacts != 1 || state.Certificate != *d.Certificate || state.Serial != "42" {
							t.Fatal("artifact changed", state)
						}
					} else if artifacts != 0 || state.DenialReason == nil || *state.DenialReason != *d.DenialReason {
						t.Fatal("denial changed", state)
					}
					t.Logf("fault=%s-%s state=%s artifacts=%d capturedEvents=%d replayEvents=0", action, point, state.State, artifacts, count)
					if strings.Contains(b.logs.String(), `"event":"`+event+`"`) {
						t.Fatal("reconstructed event on replay")
					}
					changed := api.Decision{V: 1, Decision: "denied"}
					code := "policy_rejected"
					changed.DenialCode = &code
					requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, changed)), 409)
				})
			}
		}
	}
}

func TestCAFileFaultChild(t *testing.T) {
	if os.Getenv("ROGER_CA_FAULT_CHILD") != "1" {
		t.Skip("subprocess helper")
	}
	var input faultInput
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		t.Fatal(err)
	}
	store, err := Open(t.Context(), input.Config.StateDir, input.Config.BrokerID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.saveCA(input.Config.StateDir, input.Target, string(input.Body)); err != nil {
		t.Fatal(err)
	}
	t.Fatal("fault did not execute")
}
func TestCAFileProcessCrash(t *testing.T) {
	for _, point := range []string{"ca-before-link", "ca-after-link"} {
		t.Run(point, func(t *testing.T) {
			b := setupBroker(t)
			text := ssh.MarshalAuthorizedKey(b.ca.signer.PublicKey())
			fp := ssh.FingerprintSHA256(b.ca.signer.PublicKey())
			command := exec.Command(os.Args[0], "-test.run=^TestCAFileFaultChild$")
			command.Env = append(os.Environ(), "ROGER_CA_FAULT_CHILD=1", "ROGER_FAULT=file-crash-"+point)
			command.Stdin = bytes.NewReader(encoded(t, faultInput{Config: b.config, Target: fp, Body: text}))
			output, err := command.CombinedOutput()
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 86 {
				t.Fatal(err, string(output))
			}
			target := filepath.Join(b.config.StateDir, "phone-ca", caFileName(fp))
			actual, err := os.ReadFile(target)
			if point == "ca-before-link" {
				if !os.IsNotExist(err) {
					t.Fatal("target published early", err)
				}
			} else if err != nil || !bytes.Equal(actual, text) {
				t.Fatal("partial target", err)
			}
			if err := b.store.saveCA(b.config.StateDir, fp, string(text)); err != nil {
				t.Fatal(err)
			}
			if err := b.store.saveCA(b.config.StateDir, fp, "different key"); err == nil {
				t.Fatal("overwrote saved CA")
			}
			actual, err = os.ReadFile(target)
			if err != nil || !bytes.Equal(actual, text) {
				t.Fatal("CA replaced", err)
			}
		})
	}
}
