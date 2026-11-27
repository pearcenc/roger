package rogercli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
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
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

// This opt-in check requires a local OpenSSH server executable and uses only
// an ephemeral listener, synthetic keys and the invoking Unix account.
func TestExportedCertificateWorksWithOpenSSHOffline(t *testing.T) {
	if os.Getenv("ROGER_TEST_OPENSSH") != "1" {
		t.Skip("set ROGER_TEST_OPENSSH=1 to exercise a disposable local sshd")
	}
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	path, config := testConfig(t)
	if err := identity(config, io.Discard); err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var state api.State
	broker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var response any
		switch {
		case r.URL.Path == "/v2/authority":
			response = api.Authority{V: 1, CAFingerprint: ssh.FingerprintSHA256(ca.PublicKey())}
		case r.Method == "POST" && r.URL.Path == "/v2/requests":
			var request api.CertificateRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(request.PublicKey))
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			cert := &ssh.Certificate{
				Key: key, Serial: 1, CertType: ssh.UserCert, KeyId: "roger:" + request.RequestID,
				ValidPrincipals: []string{request.HostID + ":" + request.Account},
				ValidAfter:      request.CreatedAt - wire.CertificateBackdateSeconds,
				ValidBefore:     request.CreatedAt + uint64(request.DurationSeconds),
				Permissions: ssh.Permissions{CriticalOptions: map[string]string{"source-address": "127.0.0.1/32"},
					Extensions: map[string]string{"permit-pty": ""}},
			}
			if err := cert.SignCert(rand.Reader, ca); err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			state = api.State{V: 1, RequestID: request.RequestID, State: "pending", CreatedAt: request.CreatedAt, ExpiresAt: request.ExpiresAt}
			response = state
			state.State, state.Certificate = "issued", string(ssh.MarshalAuthorizedKey(cert))
			w.WriteHeader(201)
		default:
			response = state
		}
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Error(err)
		}
	}))
	defer broker.Close()
	config.BrokerURL = broker.URL
	client, err := newBrokerClient(config)
	if err != nil {
		t.Fatal(err)
	}
	client.client = broker.Client()
	root := runtimeDir(path)
	if err := sweep(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	exported := filepath.Join(filepath.Dir(path), "exported")
	var out, stderr bytes.Buffer
	if code := onlineWithClient(t.Context(), config, root, []string{
		"cert", "test-host", "--account", account.Username, "--source", "127.0.0.1/32", "--out", exported,
	}, &out, &stderr, client); code != 0 {
		t.Fatalf("certificate export failed (%d): %s", code, stderr.String())
	}
	broker.Close()

	const hostID = "test-host"
	server := newDisposableSSHD(t, ca.PublicKey(), hostID, account.Username)
	output, diagnostic, err := server.login(t, "-F", "none",
		"-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "GlobalKnownHostsFile=none", "-o", "UserKnownHostsFile="+server.knownHosts,
		"-o", "HostKeyAlias="+hostID, "-i", filepath.Join(exported, "identity"),
		"-o", "CertificateFile=none",
		"-p", fmt.Sprint(server.port()), account.Username+"@127.0.0.1")
	if err != nil || output != "roger-login-ok\n" || diagnostic != "" {
		t.Fatalf("offline SSH failed: %v stdout=%q stderr=%q", err, output, diagnostic)
	}
}

type disposableSSHD struct {
	listener   *net.TCPListener
	path       string
	config     string
	knownHosts string
	principals string
}

func newDisposableSSHD(t *testing.T, ca ssh.PublicKey, hostID, account string) disposableSSHD {
	t.Helper()
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if output, err := exec.CommandContext(t.Context(), "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, "host")).CombinedOutput(); err != nil {
		t.Fatalf("generate synthetic host key: %v: %s", err, output)
	}
	hostPublic, err := os.ReadFile(filepath.Join(dir, "host.pub"))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"ca.pub":      ssh.MarshalAuthorizedKey(ca),
		"principals":  []byte(hostID + ":" + account + "\n"),
		"known_hosts": append([]byte(hostID+" "), hostPublic...),
		"sshd_config": fmt.Appendf(nil, "HostKey %s/host\nTrustedUserCAKeys %s/ca.pub\nAuthorizedPrincipalsFile %s/principals\nAuthorizedKeysFile none\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nStrictModes no\n", dir, dir, dir),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return disposableSSHD{listener: listener, path: sshd, config: filepath.Join(dir, "sshd_config"),
		knownHosts: filepath.Join(dir, "known_hosts"), principals: filepath.Join(dir, "principals")}
}

func (s disposableSSHD) port() int { return s.listener.Addr().(*net.TCPAddr).Port }

func (s disposableSSHD) login(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	if err := s.listener.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	sshClient := exec.CommandContext(ctx, "ssh", append(args, "printf 'roger-login-ok\n'")...)
	var out, stderr bytes.Buffer
	sshClient.Stdout, sshClient.Stderr = &out, &stderr
	if err := sshClient.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sshClient.Wait() })
	connection, err := s.listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	socket, err := connection.File()
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	server := exec.CommandContext(ctx, s.path, "-i", "-e", "-f", s.config)
	var serverLog bytes.Buffer
	server.Stdin, server.Stdout, server.Stderr = socket, socket, &serverLog
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	_ = socket.Close()
	_ = connection.Close()
	clientErr := sshClient.Wait()
	// An inetd sshd may return 255 for a normal client disconnect.
	_ = server.Wait()
	if clientErr == nil && !strings.Contains(serverLog.String(), "ED25519-CERT") {
		t.Fatal("OpenSSH succeeded without certificate authentication")
	}
	return out.String(), stderr.String(), clientErr
}
