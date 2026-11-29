package rogercli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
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
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

func testConfig(t *testing.T) (string, config) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c := config{BrokerURL: "https://broker.example", RequesterID: "test-agent", IdentityFile: filepath.Join(dir, "identity"), KnownHostsFile: filepath.Join(dir, "known_hosts"), SSHTargets: map[string]sshTarget{"test-host": {Address: "127.0.0.1", Port: 2222, Account: "agent"}}, SourceAddresses: map[string][]string{"test-host": {"192.0.2.9/32"}}}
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
	r, body, directory, err := prepareRequest(t.Context(), c, root, host{ID: "test-host"}, requestOptions{account: "agent", reason: "test", timeout: 300 * time.Second, duration: 20 * time.Minute, sources: []string{"198.51.100.0/24", "192.0.2.9/32", "192.0.2.9/32"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	second, _, secondDir, err := prepareRequest(t.Context(), c, root, host{ID: "test-host"}, requestOptions{account: "agent", timeout: 300 * time.Second, duration: 20 * time.Minute, sources: []string{"192.0.2.9/32"}})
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
	r, _, directory, err := prepareRequest(t.Context(), c, root, host{ID: "test-host"}, options)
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
	caPrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	validBefore := r.CreatedAt + uint64(r.DurationSeconds)
	cert := &ssh.Certificate{Key: leaf.PublicKey(), Serial: 1, CertType: ssh.UserCert, KeyId: "roger:" + r.RequestID, ValidAfter: r.CreatedAt - 60, ValidBefore: validBefore, ValidPrincipals: []string{r.HostID + ":" + r.Account}, Permissions: ssh.Permissions{CriticalOptions: map[string]string{"source-address": strings.Join(r.SourceAddresses, ",")}, Extensions: map[string]string{"permit-pty": ""}}}
	if err = cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if err = atomicWrite(filepath.Join(directory, "identity-cert.pub"), ssh.MarshalAuthorizedKey(cert)); err != nil {
		t.Fatal(err)
	}
	if err = writeState(directory, accessRecord{Request: r, State: "ready", ValidBefore: validBefore}); err != nil {
		t.Fatal(err)
	}
	if cached, ok := findCachedAccess(root, c, "test-host", options, ssh.FingerprintSHA256(ca.PublicKey())); !ok || cached.request.RequestID != r.RequestID {
		t.Fatal("exact access was not reused")
	}
	if cached, ok := findCachedAccess(root, c, "test-host", options, ssh.FingerprintSHA256(ca.PublicKey())); !ok || cached.request.RequestID != r.RequestID {
		t.Fatal("same approval was not reusable for a second connection")
	}
	changed := options
	changed.sources = []string{"198.51.100.1/32"}
	if _, ok := findCachedAccess(root, c, "test-host", changed, ssh.FingerprintSHA256(ca.PublicKey())); ok {
		t.Fatal("access reused across source scopes")
	}
	changed = options
	changed.account = "root"
	if _, ok := findCachedAccess(root, c, "test-host", changed, ssh.FingerprintSHA256(ca.PublicKey())); ok {
		t.Fatal("access reused across accounts")
	}
	other := c
	other.BrokerURL = "https://other.example"
	if _, ok := findCachedAccess(root, other, "test-host", options, ssh.FingerprintSHA256(ca.PublicKey())); ok {
		t.Fatal("access reused across brokers")
	}
	replacementPEM, _, err := keyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(c.IdentityFile, replacementPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := findCachedAccess(root, c, "test-host", options, ssh.FingerprintSHA256(ca.PublicKey())); ok {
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

func TestConfiguredSSHSourceAndAccountSelection(t *testing.T) {
	t.Parallel()
	target := sshTarget{Address: "127.0.0.1", Port: 22, Account: "configured", SourcePreserving: true}
	c := config{SSHTargets: map[string]sshTarget{"test-host": target}}
	options := requestOptions{}
	id, selected, err := resolveSSHTarget(t.Context(), c, "test-host", &options)
	if err != nil || id != "test-host" || selected.Address != "127.0.0.1" ||
		options.account != "configured" || strings.Join(options.sources, ",") != "127.0.0.1/32" {
		t.Fatalf("direct route inference: %s %v %v %v", id, selected, options, err)
	}
	target.SourcePreserving = false
	c.SSHTargets["test-host"] = target
	if _, _, err := resolveSSHTarget(t.Context(), c, "test-host", &requestOptions{}); err == nil {
		t.Fatal("inferred a source on a path whose visible source is unknown")
	}
	options = requestOptions{account: "override", sources: []string{"192.0.2.9/32"}}
	if _, _, err := resolveSSHTarget(t.Context(), c, "named@test-host", &options); err != nil ||
		options.account != "override" || strings.Join(options.sources, ",") != "192.0.2.9/32" {
		t.Fatalf("explicit NAT source and account override: %v %v", options, err)
	}
	options.account = ""
	if _, _, err := resolveSSHTarget(t.Context(), c, "named@test-host", &options); err != nil || options.account != "named" {
		t.Fatalf("destination account override: %v %v", options, err)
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
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	r := request{RequestID: strings.Repeat("a", 32), HostID: "test-host", Account: "agent", CreatedAt: 900, ExpiresAt: 1200, DurationSeconds: wire.MinCertificateDurationSeconds, SourceAddresses: []string{"192.0.2.9/32"}}
	cert := &ssh.Certificate{Key: leaf, Serial: 1, CertType: ssh.UserCert, KeyId: "roger:" + r.RequestID, ValidAfter: 900, ValidBefore: 1260, ValidPrincipals: []string{"test-host:agent"}, Permissions: ssh.Permissions{CriticalOptions: map[string]string{"source-address": "192.0.2.9/32"}, Extensions: map[string]string{"permit-pty": ""}}}
	if err = cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	if _, err = checkCertificate(ssh.MarshalAuthorizedKey(cert), r, leaf, ssh.FingerprintSHA256(ca.PublicKey()), 1000); err != nil {
		t.Fatal(err)
	}
	for _, now := range []uint64{899, 1260} {
		if _, err = checkCertificate(ssh.MarshalAuthorizedKey(cert), r, leaf, ssh.FingerprintSHA256(ca.PublicKey()), now); err == nil {
			t.Fatal("invalid validity accepted")
		}
	}
	other := r
	other.RequestID = strings.Repeat("b", 32)
	if _, err = checkCertificate(ssh.MarshalAuthorizedKey(cert), other, leaf, ssh.FingerprintSHA256(ca.PublicKey()), 1000); err == nil {
		t.Fatal("wrong ID accepted")
	}
	cert.Signature.Blob[0] ^= 1
	if _, err = checkCertificate(ssh.MarshalAuthorizedKey(cert), r, leaf, ssh.FingerprintSHA256(ca.PublicKey()), 1000); err == nil {
		t.Fatal("tampered certificate accepted")
	}
	cert.CertType = ssh.HostCert
	if _, err = checkCertificate(ssh.MarshalAuthorizedKey(cert), r, leaf, ssh.FingerprintSHA256(ca.PublicKey()), 1000); err == nil {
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
