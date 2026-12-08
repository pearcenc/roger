package rogercli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRegistrationBootstrapPreservesIdentity(t *testing.T) {
	for _, location := range []string{"explicit", "xdg", "fallback"} {
		t.Run(location, func(t *testing.T) {
			home := t.TempDir()
			base := filepath.Join(home, "xdg")
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", base)
			primary := filepath.Join(base, "roger", "roger.json")
			fallback := filepath.Join(home, ".roger", "roger.json")
			path := primary
			var flags []string
			switch location {
			case "explicit":
				path = filepath.Join(home, "private", "custom.json")
				flags = []string{"--config", path}
			case "fallback":
				path = fallback
				writeDiscoveryConfig(t, path, `{"brokerUrl":"https://broker.invalid","requesterId":"new-agent","label":"My agent","identityFile":"~/.roger/identity"}`)
				if code := Run(t.Context(), []string{"identity", "init"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 {
					t.Fatal("could not initialize fallback identity")
				}
			}
			checkRegistrationIdentity(t, path, flags)
			for _, unselected := range []string{primary, fallback} {
				if unselected != path {
					if _, err := os.Lstat(unselected); !os.IsNotExist(err) {
						t.Fatal("registration touched an unselected profile", unselected, err)
					}
				}
			}
		})
	}
}

func checkRegistrationIdentity(t *testing.T, path string, flags []string) {
	t.Helper()
	directory := filepath.Dir(path)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var output bytes.Buffer
	args := append(flags, "register", "--broker", "https://broker.invalid", "--id", "new-agent", "--name", "My agent")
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
