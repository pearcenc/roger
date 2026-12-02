package rogercli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestHostCommandsPreserveTrustAndProfile(t *testing.T) {
	profile, c := testConfig(t)
	c.KnownHostsFile = filepath.Join(filepath.Dir(profile), "pins")
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(profile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	run := func(want int, args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		if got := Run(t.Context(), append([]string{"--config", profile}, args...), &out, &diag); got != want {
			t.Fatalf("%s: got %d expected %d: %s", args[0], got, want, &diag)
		}
		return out.String()
	}
	_, key, err := keyPEM()
	if err != nil {
		t.Fatal(err)
	}
	add := []string{"hosts", "add", "storage", "--address", "storage.example", "--account", "deploy", "--source", "192.0.2.1/32", "--host-key", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))}
	run(0, add...)
	run(0, add...)
	orig, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := os.ReadFile(c.KnownHostsFile)
	if err != nil {
		t.Fatal(err)
	}
	add[4] = "other.example"
	run(1, add...)
	add[4] = "storage.example"
	_, other, err := keyPEM()
	if err != nil {
		t.Fatal(err)
	}
	add[len(add)-1] = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(other)))
	run(1, add...)
	after, err := os.ReadFile(profile)
	if err != nil || !bytes.Equal(orig, after) {
		t.Fatal("conflict changed profile")
	}
	after, err = os.ReadFile(c.KnownHostsFile)
	if err != nil || !bytes.Equal(after, pins) {
		t.Fatal("conflict changed pins")
	}
	var listed []listedHost
	if err = json.Unmarshal([]byte(run(0, "hosts", "list", "--json")), &listed); err != nil || len(listed) != 2 || listed[0].ID != "storage" || listed[0].DefaultAccount != "deploy" || len(listed[0].SourceAddresses) != 1 {
		t.Fatal("wrong configured targets", err)
	}
	status := run(0, "ssh-config", "status", "deploy@storage", "--json")
	if !strings.Contains(status, `"next":"ssh-config init"`) {
		t.Fatal(status)
	}
	run(0, "ssh-config", "init", "storage")
	if got := run(0, "ssh-config", "status", "storage"); !strings.Contains(got, `"next":"ssh-config refresh"`) {
		t.Fatal(got)
	}
	if !strings.Contains(run(0, "hosts", "list"), `"alias":"roger-storage-`) {
		t.Fatal("initialized alias missing")
	}
}
func TestInstalledIncludeIsolationAndPrecedence(t *testing.T) {
	profile, c := testConfig(t)
	writeNativeTestPin(t, c.KnownHostsFile)
	primary, err := initializeNativeSSHConfig(profile, c, "test-host", "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := initializeNativeSSHConfig(profile+".other", c, "test-host", "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config")
	old := []byte("Host unrelated\n    User old-user\nHost *\n    StrictHostKeyChecking no\n    IdentityFile /old-key\n")
	if err = os.WriteFile(path, old, 0600); err != nil {
		t.Fatal(err)
	}
	if err = installNativeInclude(t.Context(), profile, path); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path + ".before-roger")
	if err != nil || !bytes.Equal(saved, old) {
		t.Fatal("existing config lost")
	}
	contents, _ := os.ReadFile(path)
	if err = installNativeInclude(t.Context(), profile, path); err != nil {
		t.Fatal(err)
	}
	again, _ := os.ReadFile(path)
	if !bytes.Equal(contents, again) {
		t.Fatal("second install changed config")
	}
	effective := func(host string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "ssh", "-G", "-F", path, host).Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	settings := effective(primary.Alias)
	if !strings.Contains(settings, "hostkeyalias test-host\n") || strings.Contains(settings, "identityfile /old-key\n") {
		t.Fatal("managed alias did not isolate trust/identity settings")
	}
	if strings.Contains(effective(other.Alias), "hostkeyalias test-host") {
		t.Fatal("other profile included")
	}
	if !strings.Contains(effective("unrelated"), "user old-user\n") {
		t.Fatal("lost original alias")
	}
	newAlias, err := initializeNativeSSHConfig(profile, c, "other@test-host", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(effective(newAlias.Alias), "user other\n") {
		t.Fatal("new alias unavailable")
	}
	managed := filepath.Join(filepath.Dir(path), "managed-config")
	if err = os.Symlink(path, managed); err != nil {
		t.Fatal(err)
	}
	if err = installNativeInclude(t.Context(), profile, managed); err == nil || !strings.Contains(err.Error(), "Include") {
		t.Fatal("missing declarative alternative")
	}
}
