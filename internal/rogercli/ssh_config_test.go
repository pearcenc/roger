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

func TestNativeSSHConfigInit(t *testing.T) {
	profile, c := testConfig(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	userConfig := []byte("Include custom.conf\nHost *\n    StrictHostKeyChecking no\n    ControlMaster auto\n")
	userConfigPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(userConfigPath, userConfig, 0600); err != nil {
		t.Fatal(err)
	}
	include := []byte("Host custom\n    HostName 192.0.2.1\n")
	includePath := filepath.Join(sshDir, "custom.conf")
	if err := os.WriteFile(includePath, include, 0600); err != nil {
		t.Fatal(err)
	}
	c.KnownHostsFile = filepath.Join(home, "known hosts")
	c.SourceAddresses = nil
	c.BrokerURL = "https://127.0.0.1:1"
	_, hostKey, err := keyPEM()
	if err != nil {
		t.Fatal(err)
	}
	pin := append([]byte("test-host "), ssh.MarshalAuthorizedKey(hostKey)...)
	if err := os.WriteFile(c.KnownHostsFile, pin, 0600); err != nil {
		t.Fatal(err)
	}
	configJSON, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	otherProfile := filepath.Join(filepath.Dir(profile), "other.json")
	for _, path := range []string{profile, otherProfile} {
		if err := os.WriteFile(path, configJSON, 0600); err != nil {
			t.Fatal(err)
		}
	}
	init := func(profile string, args ...string) nativeSSHLocation {
		t.Helper()
		var out, stderr bytes.Buffer
		if code := Run(t.Context(), append([]string{"--config", profile, "ssh-config", "init"}, args...), &out, &stderr); code != 0 {
			t.Fatalf("init exited %d: %s", code, &stderr)
		}
		var result nativeSSHLocation
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := init(profile, "test-host")
	if got := init(profile, "test-host"); got != first {
		t.Fatalf("repeated init changed the alias: %v and %v", first, got)
	}
	override := init(profile, "named@test-host", "--account", "deploy")
	other := init(otherProfile, "test-host")
	if first.Alias == override.Alias || first.Alias == other.Alias || first.ConfigFile == other.ConfigFile {
		t.Fatal("different profile or account shared an alias or config")
	}
	for path, want := range map[string][]byte{userConfigPath: userConfig, includePath: include} {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("init modified preexisting SSH config %s", path)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(first.ConfigFile), "current")); !os.IsNotExist(err) {
		t.Fatal("init unexpectedly published credentials", err)
	}

	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh required to verify effective config")
	}
	for location, account := range map[nativeSSHLocation]string{first: "agent", other: "agent", override: "deploy"} {
		config, err := exec.CommandContext(t.Context(), "ssh", "-G", "-F", location.ConfigFile, location.Alias).Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{
			"user " + account, "hostname 127.0.0.1", "port 2222", "addressfamily inet", "hostkeyalias test-host",
			"identityfile " + filepath.Join(filepath.Dir(location.ConfigFile), "current", "identity"),
			"userknownhostsfile " + c.KnownHostsFile, "globalknownhostsfile none", "stricthostkeychecking true",
			"identitiesonly yes", "identityagent none", "controlmaster false",
			"pubkeyacceptedalgorithms ssh-ed25519-cert-v01@openssh.com",
		} {
			if !strings.Contains("\n"+string(config), "\n"+line+"\n") {
				t.Errorf("effective OpenSSH config missing %q", line)
			}
		}
	}
}

func TestNativeSSHConfigRejectsMissingPinAndCollision(t *testing.T) {
	t.Parallel()
	profile, c := testConfig(t)
	_, hostKey, err := keyPEM()
	if err != nil {
		t.Fatal(err)
	}
	pin := ssh.MarshalAuthorizedKey(hostKey)
	if err := os.WriteFile(c.KnownHostsFile, append([]byte("* "), pin...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := initializeNativeSSHConfig(profile, c, "test-host", ""); err == nil {
		t.Fatal("wildcard alone was accepted as an explicit host pin")
	}
	if err := os.WriteFile(c.KnownHostsFile, bytes.Join([][]byte{append([]byte("test-host "), pin...), append([]byte("* "), pin...)}, nil), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := initializeNativeSSHConfig(profile, c, "test-host", ""); err == nil {
		t.Fatal("wildcard could supplement the explicit pin")
	}
	if err := os.WriteFile(c.KnownHostsFile, append([]byte("test-host "), pin...), 0600); err != nil {
		t.Fatal(err)
	}
	location, err := initializeNativeSSHConfig(profile, c, "test-host", "")
	if err != nil {
		t.Fatal(err)
	}
	original := []byte("Host conflicting-config\n")
	if err := os.WriteFile(location.ConfigFile, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := initializeNativeSSHConfig(profile, c, "test-host", ""); err == nil {
		t.Fatal("conflicting config was accepted")
	}
	saved, err := os.ReadFile(location.ConfigFile)
	if err != nil || !bytes.Equal(original, saved) {
		t.Fatal("conflicting config was modified")
	}
}
