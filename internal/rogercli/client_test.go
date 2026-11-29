package rogercli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

func TestSignedHTTPAndRedirectRejection(t *testing.T) {
	t.Parallel()
	path, c := testConfig(t)
	var out bytes.Buffer
	if err := identity(c, &out); err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		pattern := regexp.MustCompile(`^Roger1 key="([^"]+)", ts="([0-9]+)", sig="([^"]+)"$`)
		parts := pattern.FindStringSubmatch(r.Header.Get("Authorization"))
		if parts == nil {
			t.Error("missing auth")
			w.WriteHeader(401)
			return
		}
		timestamp, err := strconv.ParseUint(parts[2], 10, 64)
		if err != nil {
			t.Error(err)
			return
		}
		sig, err := base64.StdEncoding.DecodeString(parts[3])
		if err != nil {
			t.Error(err)
			return
		}
		private, err := os.ReadFile(c.IdentityFile)
		if err != nil {
			t.Error(err)
			return
		}
		signer, err := ssh.ParsePrivateKey(private)
		if err != nil {
			t.Error(err)
			return
		}
		message, err := wire.HTTPAuthMessage(wire.HTTPAuthFields{Audience: server.URL, Key: parts[1], Method: r.Method, Target: r.URL.RequestURI(), TS: timestamp, Body: body})
		if err != nil || !wire.VerifyApplicationSignature(signer.PublicKey().Marshal(), message, sig) {
			t.Error("wrong signature")
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, server.URL+"/should-not-follow", http.StatusFound)
			return
		}
		if r.URL.Path == "/should-not-follow" {
			t.Error("redirect followed")
		}
		_, _ = io.WriteString(w, `{"v":1,"caFingerprint":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`)
	}))
	defer server.Close()
	c.BrokerURL = server.URL
	client, err := newBrokerClient(c)
	if err != nil {
		t.Fatal(err)
	}
	client.client = &http.Client{Transport: server.Client().Transport, Timeout: time.Second, CheckRedirect: client.client.CheckRedirect}
	var authority api.Authority
	if err = client.call(t.Context(), "GET", "/v2/authority?x=1", nil, &authority); err != nil {
		t.Fatal(err)
	}
	if err = client.call(t.Context(), "GET", "/redirect", nil, &authority); err == nil {
		t.Fatal("redirect accepted")
	}
	if _, err = os.Stat(path); err != nil {
		t.Fatal(err)
	}
}
func TestOnlineDenialAndLeafCleanup(t *testing.T) {
	t.Parallel()
	path, c := testConfig(t)
	var output, stderr bytes.Buffer
	if err := identity(c, &output); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var saved api.CertificateRequest
	var creation []byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "GET" && r.URL.Path == "/v2/authority":
			_, _ = io.WriteString(w, `{"v":1,"caFingerprint":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`)
		case r.Method == "POST" && r.URL.Path == "/v2/requests":
			var err error
			creation, err = io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			if err = api.Decode(creation, &saved); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			_, _ = fmt.Fprintf(w, `{"v":1,"requestId":%q,"state":"pending","createdAt":%d,"expiresAt":%d}`, saved.RequestID, saved.CreatedAt, saved.ExpiresAt)
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v2/requests/"):
			note := "change direction\u001b[31m"
			body, err := json.Marshal(api.State{V: 1, RequestID: saved.RequestID, State: "denied", CreatedAt: saved.CreatedAt, ExpiresAt: saved.ExpiresAt, DenialCode: "user_denied", DenialReason: &note})
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = w.Write(body)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	c.BrokerURL = server.URL
	client, err := newBrokerClient(c)
	if err != nil {
		t.Fatal(err)
	}
	client.client = server.Client()
	root := runtimeDir(path)
	if err = sweep(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	status := onlineWithClient(t.Context(), c, root, []string{"ssh", "test-host", "--reason", "test", "--duration", "6h", "--timeout", "45s", "--", "id"}, &output, &stderr, client)
	if status != 2 || output.Len() != 0 {
		t.Fatal(status, output.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "user_denied") || strings.ContainsRune(stderr.String(), '\u001b') {
		t.Fatal("unsafe denial rendering", stderr.String())
	}
	if _, err = os.Stat(filepath.Join(root, saved.RequestID)); !os.IsNotExist(err) {
		t.Fatal("leaf retained after denial")
	}
	if saved.DurationSeconds != 21600 || saved.ExpiresAt-saved.CreatedAt != 45 {
		t.Fatal("online request did not carry the selected duration and timeout")
	}
	intent, err := intents.Certificate(saved, c.BrokerURL)
	if err != nil {
		t.Fatal(err)
	}
	private, err := readFile(c.IdentityFile, true)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	if !wire.VerifyApplicationSignature(signer.PublicKey().Marshal(), intent.Message(), saved.IntentSignature) {
		t.Fatal("online intent not bound to broker")
	}
}
func TestNoSourceMakesNoNetworkRequest(t *testing.T) {
	t.Parallel()
	path, c := testConfig(t)
	var out bytes.Buffer
	if err := identity(c, &out); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("network called without source CIDRs") }))
	defer server.Close()
	c.BrokerURL = server.URL
	c.SourceAddresses = nil
	client, err := newBrokerClient(c)
	if err != nil {
		t.Fatal(err)
	}
	client.client = server.Client()
	if code := onlineWithClient(t.Context(), c, runtimeDir(path), []string{"ssh", "test-host", "--account", "agent"}, &out, &out, client); code != 1 {
		t.Fatal(code)
	}
}

func TestBrokerOutageBlocksCachedSSHAndReadyStatus(t *testing.T) {
	path, c := testConfig(t)
	if err := identity(c, io.Discard); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("closed broker handled a request")
	}))
	c.BrokerURL = server.URL
	client, err := newBrokerClient(c)
	if err != nil {
		t.Fatal(err)
	}
	client.client = server.Client()
	server.Close()
	root := runtimeDir(path)
	if err = sweep(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	options := requestOptions{account: "agent", duration: 20 * time.Minute, timeout: time.Minute, sources: []string{"192.0.2.9/32"}}
	request, _, directory, err := prepareRequest(t.Context(), c, root, host{ID: "test-host"}, options)
	if err != nil {
		t.Fatal(err)
	}
	key, err := readFile(filepath.Join(directory, "identity"), true)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ssh.ParsePrivateKey(key)
	if err != nil {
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
	cert := &ssh.Certificate{
		Key: leaf.PublicKey(), Serial: 1, CertType: ssh.UserCert, KeyId: "roger:" + request.RequestID,
		ValidAfter: request.CreatedAt - wire.CertificateBackdateSeconds, ValidBefore: request.CreatedAt + uint64(request.DurationSeconds),
		ValidPrincipals: []string{"test-host:agent"},
		Permissions: ssh.Permissions{CriticalOptions: map[string]string{"source-address": "192.0.2.9/32"},
			Extensions: map[string]string{"permit-pty": ""}},
	}
	if err = cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if err = atomicWrite(filepath.Join(directory, "identity-cert.pub"), ssh.MarshalAuthorizedKey(cert)); err != nil {
		t.Fatal(err)
	}
	if err = writeState(directory, accessRecord{Request: request, State: "ready", ValidBefore: cert.ValidBefore}); err != nil {
		t.Fatal(err)
	}
	if _, ok := findCachedAccess(root, c, "test-host", options, ssh.FingerprintSHA256(ca.PublicKey())); !ok {
		t.Fatal("test did not produce a reusable certificate")
	}
	var out, stderr bytes.Buffer
	if code := accessStatus(t.Context(), c, root, request.RequestID, &out, &stderr, client); code != 5 || out.Len() != 0 {
		t.Fatalf("access reported during outage: %d %s %s", code, out.String(), stderr.String())
	}
	if code := onlineWithClient(t.Context(), c, root, []string{"ssh", "test-host"}, &out, &stderr, client); code != 5 || out.Len() != 0 {
		t.Fatalf("ssh did not stop at broker outage: %d %s %s", code, out.String(), stderr.String())
	}
}
func TestCertificateRejectionRemovesOnlineLeaf(t *testing.T) {
	for _, scenario := range []string{"wrong-leaf", "wrong-id", "host-type", "expired", "future", "unparseable"} {
		t.Run(scenario, func(t *testing.T) { t.Parallel(); testCertificateRejectionRemovesOnlineLeaf(t, scenario) })
	}
}
func testCertificateRejectionRemovesOnlineLeaf(t *testing.T, scenario string) {
	path, c := testConfig(t)
	var out bytes.Buffer
	if err := identity(c, &out); err != nil {
		t.Fatal(err)
	}
	caPrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	var saved api.CertificateRequest
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/authority":
			_ = json.NewEncoder(w).Encode(api.Authority{V: 1, CAFingerprint: ssh.FingerprintSHA256(ca.PublicKey())})
		case "/v2/requests":
			b, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			if err = api.Decode(b, &saved); err != nil {
				t.Error(err)
				return
			}
			leaf, _, err := keyPEM()
			if err != nil {
				t.Error(err)
				return
			}
			wrong, err := ssh.ParsePrivateKey(leaf)
			if err != nil {
				t.Error(err)
				return
			}
			cert := &ssh.Certificate{Key: wrong.PublicKey(), CertType: ssh.UserCert, KeyId: "roger:" + saved.RequestID, ValidAfter: 1, ValidBefore: uint64(time.Now().Unix()) + 300}
			if scenario != "wrong-leaf" {
				leaf, _, _, _, err := ssh.ParseAuthorizedKey([]byte(saved.PublicKey))
				if err != nil {
					t.Error(err)
					return
				}
				cert.Key = leaf
			}
			switch scenario {
			case "wrong-id":
				cert.KeyId = "roger:" + strings.Repeat("f", 32)
			case "host-type":
				cert.CertType = ssh.HostCert
			case "expired":
				cert.ValidBefore = uint64(time.Now().Unix()) - 1
			case "future":
				cert.ValidAfter = uint64(time.Now().Unix()) + 3600
				cert.ValidBefore = cert.ValidAfter + 300
			}
			if err = cert.SignCert(rand.Reader, ca); err != nil {
				t.Error(err)
				return
			}
			text := string(ssh.MarshalAuthorizedKey(cert))
			if scenario == "unparseable" {
				text = "not a certificate"
			}
			b, err = json.Marshal(api.State{V: 1, RequestID: saved.RequestID, State: "issued", CreatedAt: saved.CreatedAt, ExpiresAt: saved.ExpiresAt, Certificate: text})
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = w.Write(b)
		}
	}))
	defer server.Close()
	c.BrokerURL = server.URL
	client, err := newBrokerClient(c)
	if err != nil {
		t.Fatal(err)
	}
	client.client = server.Client()
	root := runtimeDir(path)
	if err = sweep(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	if code := onlineWithClient(t.Context(), c, root, []string{"ssh", "test-host", "--account", "agent"}, &out, &out, client); code != 4 {
		t.Fatal(code, out.String())
	}
	if _, err = os.Stat(filepath.Join(root, saved.RequestID)); !os.IsNotExist(err) {
		t.Fatal("rejected certificate retained leaf")
	}
}

func TestOnlineExpiryAndNetworkExitCodes(t *testing.T) {
	for _, scenario := range []string{"expired", "network", "bad-usage"} {
		t.Run(scenario, func(t *testing.T) {
			path, c := testConfig(t)
			var out, stderr bytes.Buffer
			if err := identity(c, &out); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if scenario == "network" {
					w.WriteHeader(403)
					io.WriteString(w, `{"error":{"code":"forbidden","message":"forbidden"}}`)
					return
				}
				if r.URL.Path == "/v2/authority" {
					_, _ = io.WriteString(w, `{"v":1,"caFingerprint":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`)
					return
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				var request api.CertificateRequest
				if err := api.Decode(body, &request); err != nil {
					t.Error(err)
					return
				}
				json.NewEncoder(w).Encode(api.State{V: 1, RequestID: request.RequestID, State: "expired", CreatedAt: request.CreatedAt, ExpiresAt: request.ExpiresAt})
			}))
			defer server.Close()
			c.BrokerURL = server.URL
			client, err := newBrokerClient(c)
			if err != nil {
				t.Fatal(err)
			}
			client.client = server.Client()
			root := runtimeDir(path)
			if err := sweep(root, time.Now()); err != nil {
				t.Fatal(err)
			}
			args := []string{"ssh", "test-host", "--account", "agent"}
			want := 3
			if scenario == "network" {
				want = 5
			}
			if scenario == "bad-usage" {
				args = append(args, "--timeout", "1s")
				want = 1
			}
			code := onlineWithClient(t.Context(), c, root, args, &out, &stderr, client)
			if code != want || out.Len() != 0 {
				t.Fatal(code, out.String(), stderr.String())
			}
			files, err := os.ReadDir(root)
			if err != nil || len(files) != 0 {
				t.Fatal("leaf retained", err, files)
			}
		})
	}
}
