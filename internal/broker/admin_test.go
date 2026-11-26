package broker

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// INT-011/012/031: local administration against a running broker's database.
func TestPhoneAdministration(t *testing.T) {
	b := setupBroker(t)
	b.register(t)
	configPath := filepath.Join(filepath.Dir(b.config.StateDir), "broker.json")
	if err := os.WriteFile(configPath, encoded(t, b.config), 0600); err != nil {
		t.Fatal(err)
	}
	id := ssh.FingerprintSHA256(b.phone.signer.PublicKey())
	var out, diagnostic bytes.Buffer
	run := func(args ...string) int {
		t.Helper()
		out.Reset()
		diagnostic.Reset()
		return Run(t.Context(), args, &out, &diagnostic)
	}
	if code := run("phone", "list", "--config", configPath); code != 0 || out.Len() != 0 || !strings.Contains(diagnostic.String(), id) || !strings.Contains(diagnostic.String(), caFileName(ssh.FingerprintSHA256(b.ca.signer.PublicKey()))) {
		t.Fatalf("list: %d %s %s", code, &out, &diagnostic)
	}
	for _, args := range [][]string{
		{"phone"}, {"phone", "unknown"}, {"phone", "revoke", ""},
		{"phone", "revoke", "invalid", "--config", configPath},
		{"pair", "--config", configPath},
		{"phone", "list", "--config", configPath, "extra"},
	} {
		if code := run(args...); code == 0 || out.Len() != 0 {
			t.Fatal(args, code, &out, &diagnostic)
		}
	}
}
