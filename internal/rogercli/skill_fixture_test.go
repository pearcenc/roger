package rogercli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/sealed"
	"golang.org/x/crypto/ssh"
)

// Run separately from agent sessions so that their tools use the built CLI and
// a real local SSH server. Only the phone decision and vault data are simulated.
func TestRogerAgentSkillFixture(t *testing.T) {
	directory := os.Getenv("ROGER_SKILL_FIXTURE_DIR")
	if directory == "" {
		t.Skip("set ROGER_SKILL_FIXTURE_DIR to a fresh private directory")
	}
	if err := privateDir(directory); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatal("skill fixture directory must be empty", err)
	}
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	host := newDisposableSSHD(t, ca.PublicKey(), "test-host", account.Username)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Minute)
	served := make(chan error, 1)
	go func() { served <- serveFixtureSSH(ctx, host) }()
	defer func() {
		cancel()
		_ = host.listener.Close()
		if err := <-served; err != nil {
			t.Error(err)
		}
	}()
	handler := &skillFixtureBroker{ca: ca, account: account.Username, decisions: make(map[string]skillFixtureDecision)}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	pin, err := os.ReadFile(host.knownHosts)
	if err != nil {
		t.Fatal(err)
	}
	knownHosts := filepath.Join(directory, "known_hosts")
	pin = append(pin, bytes.Replace(pin, []byte("test-host "), []byte("denied-host "), 1)...)
	if err := exclusiveWrite(knownHosts, pin); err != nil {
		t.Fatal(err)
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := exclusiveWrite(filepath.Join(directory, "broker.pem"), certificate); err != nil {
		t.Fatal(err)
	}
	target := sshTarget{Address: "127.0.0.1", Port: host.port(), Account: account.Username, SourceAddresses: []string{"127.0.0.1/32"}}
	for _, name := range []string{"claude", "codex"} {
		c := config{BrokerURL: server.URL, RequesterID: name, IdentityFile: filepath.Join(directory, name+".identity"),
			KnownHostsFile: knownHosts, SSHTargets: map[string]sshTarget{"test-host": target, "denied-host": target}}
		if err := identity(c, io.Discard); err != nil {
			t.Fatal(err)
		}
		body, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := exclusiveWrite(filepath.Join(directory, name+".json"), body); err != nil {
			t.Fatal(err)
		}
	}
	if err := exclusiveWrite(filepath.Join(directory, "ready"), []byte("synthetic fixture ready\n")); err != nil {
		t.Fatal(err)
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("synthetic agent fixture timed out")
		case <-ticker.C:
			if _, err := os.Stat(filepath.Join(directory, "stop")); err == nil {
				handler.mu.Lock()
				err := json.NewEncoder(os.Stdout).Encode(handler.observations)
				handler.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				return
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
	}
}

func serveFixtureSSH(ctx context.Context, host disposableSSHD) error {
	for {
		connection, err := host.listener.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		socket, err := connection.File()
		_ = connection.Close()
		if err != nil {
			return err
		}
		server := exec.CommandContext(ctx, host.path, "-i", "-e", "-f", host.config)
		server.Stdin, server.Stdout = socket, socket
		err = server.Start()
		_ = socket.Close()
		if err != nil {
			return err
		}
		_ = server.Wait() // inetd can report a failed authentication or normal disconnect.
	}
}

type skillFixtureDecision struct {
	state api.State
	ready time.Time
}

type skillFixtureObservation struct {
	Requester string `json:"requester"`
	Operation string `json:"operation"`
	Target    string `json:"target"`
	Outcome   string `json:"outcome"`
}

type skillFixtureBroker struct {
	ca           ssh.Signer
	account      string
	mu           sync.Mutex
	decisions    map[string]skillFixtureDecision
	observations []skillFixtureObservation
}

func (b *skillFixtureBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v2/authority":
		_ = json.NewEncoder(w).Encode(api.Authority{V: 1, CAFingerprint: ssh.FingerprintSHA256(b.ca.PublicKey())})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v2/requests/"):
		b.mu.Lock()
		decision, ok := b.decisions[strings.TrimPrefix(r.URL.Path, "/v2/requests/")]
		b.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		timer := time.NewTimer(time.Until(decision.ready))
		defer timer.Stop()
		select {
		case <-r.Context().Done():
		case <-timer.C:
			_ = json.NewEncoder(w).Encode(decision.state)
		}
	case r.Method == http.MethodPost && r.URL.Path == "/v2/requests":
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		state, observation, err := b.fixtureDecision(body, "https://"+r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(api.Error{Error: api.ErrorDetail{Code: "bad_request", Message: "fixture scope mismatch"}})
			return
		}
		b.mu.Lock()
		b.decisions[state.RequestID] = skillFixtureDecision{state: state, ready: time.Now().Add(4 * time.Second)}
		b.observations = append(b.observations, observation)
		b.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(api.State{V: 1, RequestID: state.RequestID, State: "pending",
			CreatedAt: state.CreatedAt, ExpiresAt: state.ExpiresAt})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (b *skillFixtureBroker) fixtureDecision(body []byte, origin string) (api.State, skillFixtureObservation, error) {
	var sshRequest api.CertificateRequest
	if err := api.DecodeV1(body, &sshRequest); err == nil && sshRequest.Operation == api.SSHOperation {
		r := sshRequest
		if (r.HostID != "test-host" && r.HostID != "denied-host") || r.Account != b.account ||
			strings.Join(r.SourceAddresses, ",") != "127.0.0.1/32" || r.DurationSeconds != 300 {
			return api.State{}, skillFixtureObservation{}, errInvalid
		}
		state := api.State{V: 1, RequestID: r.RequestID, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, State: "denied", DenialCode: "user_denied"}
		var err error
		if r.HostID == "test-host" {
			state.State, state.DenialCode = "issued", ""
			state.Certificate, err = syntheticSSHCertificate(r, b.ca)
		}
		return state, skillFixtureObservation{r.RequesterID, r.Operation, r.HostID, state.State}, err
	}
	var r api.SecretRequest
	if err := api.DecodeV1(body, &r); err != nil || r.Operation != api.VaultReadOperation ||
		r.HostID != "test-vault" || r.ItemID == nil || *r.ItemID != "demo-item" ||
		r.ItemName == nil || *r.ItemName != "Fixture credential" {
		return api.State{}, skillFixtureObservation{}, errInvalid
	}
	item := secretItem{V: 1, Item: secretOverview{ID: *r.ItemID, Name: *r.ItemName, Category: "APICredential"},
		Fields: []secretField{{ID: "credential", Label: "Token", Type: "Concealed", Value: canary}}}
	plain, err := json.Marshal(item)
	if err != nil {
		return api.State{}, skillFixtureObservation{}, err
	}
	cipher, err := sealed.Seal(plain, secretFields(r, origin))
	state := api.State{V: 1, RequestID: r.RequestID, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
		State: "released", SealedResult: base64.StdEncoding.EncodeToString(cipher)}
	return state, skillFixtureObservation{r.RequesterID, r.Operation, r.HostID, state.State}, err
}
