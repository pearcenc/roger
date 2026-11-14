package rogercli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRegistrationBootstrapPreservesIdentity(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "private")
	path := filepath.Join(directory, "roger.json")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var output bytes.Buffer
	args := []string{"--config", path, "register", "--broker", "https://broker.invalid", "--id", "new-agent", "--name", "My agent"}
	// Cancellation prevents networking; first-run files must still be recoverable.
	if code := Run(ctx, args, &output, &output); code != 1 {
		t.Fatal(code, output.String())
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.RequesterID != "new-agent" || c.Label != "My agent" || c.IdentityFile != filepath.Join(directory, "identity") {
		t.Fatal("invalid persisted setup")
	}
	before, err := readFile(c.IdentityFile, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, c.IdentityFile, directory} {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatal("private setup permissions", p, err)
		}
	}
	if code := Run(ctx, args, &output, &output); code != 1 {
		t.Fatal(code)
	}
	after, err := readFile(c.IdentityFile, true)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("rerun replaced identity", err)
	}
	changed := append([]string(nil), args...)
	changed[len(changed)-1] = "Another agent"
	if code := Run(ctx, changed, &output, &output); code != 1 {
		t.Fatal(code)
	}
	if !bytes.Contains(output.Bytes(), []byte("options differ")) {
		t.Fatal("allowed a silent rename")
	}
}
