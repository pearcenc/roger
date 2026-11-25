package rogercli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/joshpearce/roger/internal/intents"
	"golang.org/x/crypto/ssh"
)

func testConfig(t *testing.T) (string, config) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c := config{BrokerURL: "https://broker.example", RequesterID: "test-agent", IdentityFile: filepath.Join(dir, "identity"), KnownHostsFile: filepath.Join(dir, "known_hosts"), SourceAddresses: map[string][]string{"test-host": {"192.0.2.9/32"}}}
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "roger.json")
	if err = os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(c.KnownHostsFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	return path, c
}
func TestRequestPreparation(t *testing.T) {
	t.Parallel()
	path, c := testConfig(t)
	var out, stderr bytes.Buffer
	if code := Run(t.Context(), []string{"--config", path, "identity", "init"}, &out, &stderr); code != 0 {
		t.Fatal(code, stderr.String())
	}
	if !strings.Contains(out.String(), "ssh-ed25519 ") || !strings.Contains(out.String(), "SHA256:") {
		t.Fatal(out.String())
	}
	if code := Run(t.Context(), []string{"--config", path, "identity", "init"}, &out, &stderr); code != 1 {
		t.Fatal("identity overwrite allowed")
	}
	root := runtimeDir(path)
	if err := sweep(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	r, body, directory, err := prepareRequest(t.Context(), c, root, host{ID: "test-host", Kind: "ssh"}, requestOptions{account: "agent", reason: "test", timeout: 300 * time.Second, duration: 20 * time.Minute, sources: []string{"198.51.100.0/24", "192.0.2.9/32", "192.0.2.9/32"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	second, _, secondDir, err := prepareRequest(t.Context(), c, root, host{ID: "test-host", Kind: "ssh"}, requestOptions{account: "agent", timeout: 300 * time.Second, duration: 20 * time.Minute, sources: []string{"192.0.2.9/32"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(secondDir) })
	if secondDir == directory || second.PublicKey == r.PublicKey || second.RequestID == r.RequestID {
		t.Fatal("leaf or request identity reused")
	}
	for _, dir := range []string{root, directory, secondDir} {
		info, err := os.Stat(dir)
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatal("unsafe key directory", err)
		}
	}
	var decoded request
	if err = decode(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.DurationSeconds != 1200 || decoded.ExpiresAt-decoded.CreatedAt != 300 {
		t.Fatal("request did not preserve independent approval and certificate lifetimes")
	}
	if !reflect.DeepEqual(r.SourceAddresses, []string{"192.0.2.9/32", "198.51.100.0/24"}) {
		t.Fatal(r.SourceAddresses)
	}
	intent, err := intents.Certificate(decoded, c.BrokerURL)
	if err != nil {
		t.Fatal(err)
	}
	private, err := os.ReadFile(c.IdentityFile)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	if err = signer.PublicKey().Verify(intent.Message(), &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: r.IntentSignature}); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{c.IdentityFile, filepath.Join(directory, "identity")} {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal(file, info, err)
		}
	}
	// Removed approval-file commands must not remain accidentally reachable.
	if code := Run(t.Context(), []string{"--config", path, "offline", "request", "test-host"}, &out, &stderr); code != 1 {
		t.Fatal("removed offline command accepted")
	}
}

func TestCachedAccessRequiresExactIdentityBrokerAndScope(t *testing.T) {
	t.Parallel()
	path, c := testConfig(t)
	if err := identity(c, io.Discard); err != nil {
		t.Fatal(err)
	}
	root := runtimeDir(path)
	if err := sweep(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	options := requestOptions{account: "agent", timeout: 300 * time.Second, duration: 20 * time.Minute, sources: []string{"192.0.2.9/32"}}
	r, _, directory, err := prepareRequest(t.Context(), c, root, host{ID: "test-host", Kind: "ssh"}, options)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM, err := readFile(filepath.Join(directory, "identity"), true)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ssh.ParsePrivateKey(leafPEM)
	if err != nil {
		t.Fatal(err)
	}
	_, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	now, validBefore := uint64(time.Now().Unix()), uint64(time.Now().Add(time.Hour).Unix())
	cert := &ssh.Certificate{Key: leaf.PublicKey(), CertType: ssh.UserCert, KeyId: "roger:" + r.RequestID, ValidAfter: now - 60, ValidBefore: validBefore}
	if err = cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if err = atomicWrite(filepath.Join(directory, "identity-cert.pub"), ssh.MarshalAuthorizedKey(cert)); err != nil {
		t.Fatal(err)
	}
	if err = writeState(directory, accessRecord{Request: r, State: "ready", ValidBefore: validBefore}); err != nil {
		t.Fatal(err)
	}
	if cached, ok := findCachedAccess(root, c, "test-host", options); !ok || cached.request.RequestID != r.RequestID {
		t.Fatal("exact access was not reused")
	}
	if cached, ok := findCachedAccess(root, c, "test-host", options); !ok || cached.request.RequestID != r.RequestID {
		t.Fatal("same approval was not reusable for a second connection")
	}
	changed := options
	changed.sources = []string{"198.51.100.1/32"}
	if _, ok := findCachedAccess(root, c, "test-host", changed); ok {
		t.Fatal("access reused across source scopes")
	}
	changed = options
	changed.account = "root"
	if _, ok := findCachedAccess(root, c, "test-host", changed); ok {
		t.Fatal("access reused across accounts")
	}
	other := c
	other.BrokerURL = "https://other.example"
	if _, ok := findCachedAccess(root, other, "test-host", options); ok {
		t.Fatal("access reused across brokers")
	}
	replacementPEM, _, err := keyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(c.IdentityFile, replacementPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := findCachedAccess(root, c, "test-host", options); ok {
		t.Fatal("access reused across requester keys")
	}
}
func TestPrivateFilesAndSources(t *testing.T) {
	t.Parallel()
	path, _ := testConfig(t)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("public config accepted")
	}
	for _, values := range [][]string{nil, {"192.0.2.9/24"}, {"::/0"}, {"192.00.2.0/24"}} {
		if _, err := canonicalSources(values); err == nil {
			t.Fatal(values)
		}
	}
}
func TestCertificateChecksAndSSHArguments(t *testing.T) {
	t.Parallel()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	r := request{RequestID: strings.Repeat("a", 32), HostID: "test-host", Account: "agent"}
	cert := &ssh.Certificate{Key: leaf, CertType: ssh.UserCert, KeyId: "roger:" + r.RequestID, ValidAfter: 900, ValidBefore: 1300}
	if err = cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	// roger intentionally does not enforce any phone/CA fingerprint or signature trust.
	cert.Signature.Blob[0] ^= 1
	if _, err = checkCertificate(ssh.MarshalAuthorizedKey(cert), r, leaf, 1000); err != nil {
		t.Fatal(err)
	}
	for _, now := range []uint64{899, 1300} {
		if _, err = checkCertificate(ssh.MarshalAuthorizedKey(cert), r, leaf, now); err == nil {
			t.Fatal("invalid validity accepted")
		}
	}
	other := r
	other.RequestID = strings.Repeat("b", 32)
	if _, err = checkCertificate(ssh.MarshalAuthorizedKey(cert), other, leaf, 1000); err == nil {
		t.Fatal("wrong ID accepted")
	}
	cert.CertType = ssh.HostCert
	if _, err = checkCertificate(ssh.MarshalAuthorizedKey(cert), r, leaf, 1000); err == nil {
		t.Fatal("host cert accepted")
	}
	args := sshArgs(host{Address: "127.0.0.1", Port: 2222}, r, "/private/key", "/private/known", []string{"printf", "hello world", "$(id)"})
	text := strings.Join(args, "\n")
	for _, option := range []string{"-F\nnone", "CertificateFile=none", "IdentitiesOnly=yes", "IdentityAgent=none", "PreferredAuthentications=publickey", "PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com", "BatchMode=yes", "ControlMaster=no", "ControlPath=none", "AddressFamily=inet", "HostKeyAlias=test-host", "UserKnownHostsFile=/private/known", "GlobalKnownHostsFile=none", "StrictHostKeyChecking=yes", "CheckHostIP=no"} {
		if !strings.Contains(text, option) {
			t.Fatal("missing", option)
		}
	}
	if !reflect.DeepEqual(args[len(args)-3:], []string{"printf", "hello world", "$(id)"}) {
		t.Fatal(args)
	}
}
func TestSweep(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "runtime")
	if err := privateDir(root); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(root, strings.Repeat("a", 32))
	fresh := filepath.Join(root, strings.Repeat("b", 32))
	for _, d := range []string{old, fresh} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	before := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(old, before, before); err != nil {
		t.Fatal(err)
	}
	if err := sweep(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("old directory retained")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("fresh directory removed")
	}

}
func FuzzStrictJSON(f *testing.F) {
	for _, s := range []string{`{"v":1}`, `{"v":1,"\u0076":2}`, `{} {}`, `{"x":[1,2,3]}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) { var r request; _ = decode(b, &r) })
}
