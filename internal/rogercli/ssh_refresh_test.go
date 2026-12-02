package rogercli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/sshcert"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

func TestNativeSSHCredentialPublicationKeepsPreviousOnInterruption(t *testing.T) {
	t.Parallel()
	profile, c := testConfig(t)
	writeNativeTestPin(t, c.KnownHostsFile)
	location, err := initializeNativeSSHConfig(profile, c, "test-host", "")
	if err != nil {
		t.Fatal(err)
	}
	scope, err := openNativeSSHRefresh(profile, c, "test-host", c.SSHTargets["test-host"], "agent")
	if err != nil {
		t.Fatal(err)
	}
	defer scope.root.Close()
	defer scope.directory.Close()
	directory := filepath.Dir(location.ConfigFile)
	firstID := strings.Repeat("1", 32)
	nextID := strings.Repeat("2", 32)
	expires := uint64(time.Now().Add(time.Minute).Unix())
	if err := scope.publish(t.Context(), firstID, expires, []byte("first key"), []byte("first cert"), publication{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := scope.publish(ctx, nextID, expires, []byte("second key"), []byte("second cert"), publication{}); !errors.Is(err, context.Canceled) {
		t.Fatal("publication did not stop", err)
	}
	assertCredentialFiles(t, directory, "first key", "first cert")
	if _, err := os.Lstat(filepath.Join(directory, nativeGenerationPrefix+nextID)); !os.IsNotExist(err) {
		t.Fatal("canceled staging was retained", err)
	}
	if err := scope.publish(t.Context(), nextID, 0, []byte("second key"), []byte("second cert"), publication{}); !errors.Is(err, errNativeCertificateExpired) {
		t.Fatal("publication did not reject expiry", err)
	}
	assertCredentialFiles(t, directory, "first key", "first cert")

	// Simulate a process that died after writing part of a generation.
	orphan := nativeGenerationPrefix + strings.Repeat("3", 32)
	if err := scope.root.Mkdir(orphan, 0700); err != nil {
		t.Fatal(err)
	}
	if err := scope.root.WriteFile(filepath.Join(orphan, "identity"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := scope.root.Symlink(orphan, ".next"); err != nil {
		t.Fatal(err)
	}
	assertCredentialFiles(t, directory, "first key", "first cert")
	if err := scope.publish(t.Context(), nextID, expires, []byte("second key"), []byte("second cert"), publication{}); err != nil {
		t.Fatal(err)
	}
	if err := scope.removeOldGenerations(nextID); err != nil {
		t.Fatal(err)
	}
	assertCredentialFiles(t, directory, "second key", "second cert")
	for _, name := range []string{orphan, nativeGenerationPrefix + firstID, ".next"} {
		if _, err := os.Lstat(filepath.Join(directory, name)); !os.IsNotExist(err) {
			t.Fatalf("superseded credential was retained: %s: %v", name, err)
		}
	}
}

func assertCredentialFiles(t *testing.T, directory, key, cert string) {
	t.Helper()
	for name, want := range map[string]string{"identity": key, "identity.pub": cert, "identity-cert.pub": cert} {
		path := filepath.Join(directory, "current", name)
		data, err := os.ReadFile(path)
		if err != nil || string(data) != want {
			t.Fatalf("wrong credential file %s: %v", name, err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("credential file %s has wrong permissions: %v", name, err)
		}
	}
}

func writeNativeTestPin(t *testing.T, path string) {
	t.Helper()
	_, key, err := keyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append([]byte("test-host "), ssh.MarshalAuthorizedKey(key)...), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentNativeSSHRefreshDoesNotSubmitTwice(t *testing.T) {
	t.Parallel()
	profile, c := testConfig(t)
	broker := newNativeApprovalBroker(t)
	c, client := broker.connect(t, c)
	writeNativeTestPin(t, c.KnownHostsFile)
	if _, err := initializeNativeSSHConfig(profile, c, "test-host", ""); err != nil {
		t.Fatal(err)
	}
	root := runtimeDir(profile)
	if err := sweep(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	polling := make(chan struct{})
	release := make(chan struct{})
	broker.mu.Lock()
	broker.polling, broker.release = polling, release
	broker.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	options := testNativeOptions("127.0.0.1/32")
	finished := make(chan int, 1)
	go func() {
		finished <- refreshNativeSSH(ctx, profile, c, root, "test-host", options, io.Discard, io.Discard, client)
	}()
	select {
	case <-polling:
	case <-ctx.Done():
		t.Fatal("first request did not reach pending approval")
	}
	var stderr bytes.Buffer
	if code := refreshNativeSSH(ctx, profile, c, root, "test-host", options, io.Discard, &stderr, client); code != 1 ||
		!strings.Contains(stderr.String(), "already running") {
		t.Fatalf("concurrent duplicate exited %d: %s", code, &stderr)
	}
	close(release)
	if code := <-finished; code != 0 {
		t.Fatalf("first refresh exited %d", code)
	}
	broker.mu.Lock()
	defer broker.mu.Unlock()
	if len(broker.requests) != 1 || broker.authorityCalls != 2 {
		t.Fatalf("unexpected broker requests: %d creates and %d authority lookups", len(broker.requests), broker.authorityCalls)
	}
}

func TestNativeSSHCredentialRefreshWithOpenSSH(t *testing.T) {
	if os.Getenv("ROGER_TEST_OPENSSH") != "1" {
		t.Skip("set ROGER_TEST_OPENSSH=1 to exercise a disposable local sshd")
	}
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	profile, c := testConfig(t)
	broker := newNativeApprovalBroker(t)
	c, client := broker.connect(t, c)
	host := newDisposableSSHD(t, broker.ca.PublicKey(), "test-host", account.Username)
	c.SSHTargets["test-host"] = sshTarget{Address: "127.0.0.1", Port: host.port(), Account: account.Username}
	c.KnownHostsFile = host.knownHosts
	location, err := initializeNativeSSHConfig(profile, c, "test-host", "")
	if err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile(location.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	root := runtimeDir(profile)
	if err := sweep(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	refresh := func(source string, status int) nativeSSHReady {
		t.Helper()
		var out, stderr bytes.Buffer
		options := testNativeOptions(source)
		code := refreshNativeSSH(t.Context(), profile, c, root, "test-host", options, &out, &stderr, client)
		if code != status {
			t.Fatalf("refresh exited %d, want %d: %s", code, status, &stderr)
		}
		if code != 0 {
			if out.Len() > 0 {
				t.Fatal("failed refresh reported success")
			}
			return nativeSSHReady{}
		}
		var result nativeSSHReady
		if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.State != "ready" || result.nativeSSHLocation != location {
			t.Fatalf("invalid ready result: %v", err)
		}
		return result
	}
	top := filepath.Join(t.TempDir(), "config")
	if err := installNativeInclude(t.Context(), profile, top); err != nil {
		t.Fatal(err)
	}
	inspect := func(now time.Time, want string) {
		t.Helper()
		state := inspectNative(profile, c, "test-host", c.SSHTargets["test-host"], account.Username, now)
		if state.State != want {
			t.Fatalf("got %+v; want %s", state, want)
		}
	}
	inspect(time.Now(), "missing")
	login := func(wantSuccess bool) {
		t.Helper()
		out, diagnostic, err := host.login(t, "-F", top, location.Alias)
		if wantSuccess && (err != nil || out != "roger-login-ok\n" || diagnostic != "") {
			t.Fatalf("native login failed: %v stdout=%q stderr=%q", err, out, diagnostic)
		}
		if !wantSuccess && (err == nil || out != "") {
			t.Fatalf("native login unexpectedly worked: %v stdout=%q", err, out)
		}
	}
	login(false)
	first := refresh("127.0.0.1/32", 0)
	inspect(time.Now(), "usable")
	inspect(time.Unix(int64(first.ValidBefore), 0), "expired")
	liveKey := filepath.Join(filepath.Dir(location.ConfigFile), "current", "identity")
	savedKey, err := readFile(liveKey, true)
	if err != nil {
		t.Fatal(err)
	}
	unrelated, _, err := keyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(liveKey, unrelated, 0600); err != nil {
		t.Fatal(err)
	}
	inspect(time.Now(), "invalid")
	if err = os.WriteFile(liveKey, savedKey, 0600); err != nil {
		t.Fatal(err)
	}
	login(true)

	broker.mu.Lock()
	broker.deny = true
	broker.mu.Unlock()
	refresh("127.0.0.1/32", 2)
	assertNativeCertificate(t, location, first)
	login(true)
	broker.mu.Lock()
	broker.deny = false
	broker.mu.Unlock()

	refresh("192.0.2.10/32", 0)
	login(false)
	second := refresh("127.0.0.1/32", 0)
	if second.RequestID == first.RequestID {
		t.Fatal("refresh reused the previous approval")
	}
	assertNativeCertificate(t, location, second)
	login(true)
	if err := os.WriteFile(host.principals, []byte("wrong-host:"+account.Username+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	login(false)
	if err := os.WriteFile(host.principals, []byte("test-host:wrong-account\n"), 0600); err != nil {
		t.Fatal(err)
	}
	login(false)
	if err := os.WriteFile(host.principals, []byte("test-host:"+account.Username+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	pin, err := os.ReadFile(host.knownHosts)
	if err != nil {
		t.Fatal(err)
	}
	writeNativeTestPin(t, host.knownHosts)
	login(false)
	if err := os.WriteFile(host.knownHosts, pin, 0600); err != nil {
		t.Fatal(err)
	}
	broker.server.Close()
	refresh("127.0.0.1/32", 5)
	login(true)
	assertNativeCertificate(t, location, second)
	savedConfig, err := os.ReadFile(location.ConfigFile)
	if err != nil || !bytes.Equal(savedConfig, config) {
		t.Fatal("refresh changed the generated SSH config", err)
	}
}

func assertNativeCertificate(t *testing.T, location nativeSSHLocation, result nativeSSHReady) {
	t.Helper()
	path := filepath.Join(filepath.Dir(location.ConfigFile), "current", "identity-cert.pub")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := sshcert.ParseText(string(text))
	if err != nil || certificate.KeyId != "roger:"+result.RequestID || certificate.ValidBefore != result.ValidBefore {
		t.Fatalf("published certificate differs from the approved generation: %v", err)
	}
}

func testNativeOptions(source string) requestOptions {
	return requestOptions{timeout: 30 * time.Second, duration: 5 * time.Minute, sources: []string{source}}
}

type nativeApprovalBroker struct {
	ca             ssh.Signer
	server         *httptest.Server
	mu             sync.Mutex
	requests       map[string]api.State
	authorityCalls int
	deny           bool
	polling        chan struct{}
	release        chan struct{}
}

func newNativeApprovalBroker(t *testing.T) *nativeApprovalBroker {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	broker := &nativeApprovalBroker{ca: ca, requests: make(map[string]api.State)}
	broker.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/authority":
			broker.mu.Lock()
			broker.authorityCalls++
			broker.mu.Unlock()
			_ = json.NewEncoder(w).Encode(api.Authority{V: 1, CAFingerprint: ssh.FingerprintSHA256(ca.PublicKey())})
		case r.Method == http.MethodPost && r.URL.Path == "/v2/requests":
			broker.submit(t, w, r)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v2/requests/"):
			broker.mu.Lock()
			polling, release := broker.polling, broker.release
			broker.polling = nil
			id := strings.TrimPrefix(r.URL.Path, "/v2/requests/")
			state := broker.requests[id]
			broker.mu.Unlock()
			if polling != nil {
				close(polling)
				select {
				case <-r.Context().Done():
					return
				case <-release:
				}
			}
			_ = json.NewEncoder(w).Encode(state)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(broker.server.Close)
	return broker
}

func (b *nativeApprovalBroker) connect(t *testing.T, c config) (config, *brokerClient) {
	t.Helper()
	if err := identity(c, io.Discard); err != nil {
		t.Fatal(err)
	}
	c.BrokerURL = b.server.URL
	client, err := newBrokerClient(c)
	if err != nil {
		t.Fatal(err)
	}
	client.client = b.server.Client()
	return c, client
}

func (b *nativeApprovalBroker) submit(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	var request api.CertificateRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		t.Error(err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	certificate, err := syntheticSSHCertificate(request, b.ca)
	if err != nil {
		t.Error(err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	pending := api.State{V: 1, RequestID: request.RequestID, State: "pending", CreatedAt: request.CreatedAt, ExpiresAt: request.ExpiresAt}
	final := pending
	b.mu.Lock()
	if b.deny {
		final.State, final.DenialCode = "denied", "user_denied"
	} else {
		final.State, final.Certificate = "issued", certificate
	}
	b.requests[request.RequestID] = final
	b.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(pending)
}

func syntheticSSHCertificate(request api.CertificateRequest, ca ssh.Signer) (string, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(request.PublicKey))
	if err != nil {
		return "", err
	}
	certificate := &ssh.Certificate{
		Key: key, Serial: 1, CertType: ssh.UserCert, KeyId: "roger:" + request.RequestID,
		ValidPrincipals: []string{request.HostID + ":" + request.Account},
		ValidAfter:      request.CreatedAt - wire.CertificateBackdateSeconds, ValidBefore: request.CreatedAt + uint64(request.DurationSeconds),
		Permissions: ssh.Permissions{CriticalOptions: map[string]string{"source-address": strings.Join(request.SourceAddresses, ",")},
			Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := certificate.SignCert(rand.Reader, ca); err != nil {
		return "", err
	}
	return string(ssh.MarshalAuthorizedKey(certificate)), nil
}
