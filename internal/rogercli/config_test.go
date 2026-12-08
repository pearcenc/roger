package rogercli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequesterConfigDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name, xdg, primary, legacy, override, want string
		wantError                                  string
	}{
		{name: "XDG wins", xdg: "absolute", primary: "valid", legacy: "valid", want: "primary"},
		{name: "unset XDG", xdg: "unset", primary: "valid", legacy: "valid", want: "primary"},
		{name: "empty XDG", primary: "valid", want: "primary"},
		{name: "relative XDG", xdg: "relative", primary: "valid", want: "primary"},
		{name: "home dot directory", xdg: "absolute", legacy: "valid", want: "legacy"},
		{name: "explicit override", xdg: "absolute", primary: "valid", legacy: "valid", override: "valid", want: "override"},
		{name: "missing explicit override", primary: "valid", override: "missing", wantError: "missing config"},
		{name: "empty explicit override", primary: "valid", override: "empty", wantError: "missing path"},
		{name: "invalid primary JSON", primary: "invalid", legacy: "valid", wantError: "load config"},
		{name: "nonprivate primary", primary: "public", legacy: "valid", wantError: "file must be private"},
		{name: "dangling primary symlink", primary: "symlink", legacy: "valid", wantError: "read config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", tc.xdg)
			base := filepath.Join(home, ".config")
			switch tc.xdg {
			case "absolute":
				base = filepath.Join(t.TempDir(), "xdg")
				t.Setenv("XDG_CONFIG_HOME", base)
			case "unset":
				if err := os.Unsetenv("XDG_CONFIG_HOME"); err != nil {
					t.Fatal(err)
				}
			}
			primary := filepath.Join(base, "roger", "roger.json")
			legacy := filepath.Join(home, ".roger", "roger.json")
			override := filepath.Join(home, "override", "custom.json")
			for _, profile := range []struct{ path, name, kind string }{
				{primary, "primary", tc.primary}, {legacy, "legacy", tc.legacy}, {override, "override", tc.override},
			} {
				switch profile.kind {
				case "valid", "public":
					fixture := fmt.Sprintf(`{"requesterId":"test","identityFile":"~/identity","sshTargets":{"%s":{"address":"example.test","port":22,"account":"agent"}}}`, profile.name)
					writeDiscoveryConfig(t, profile.path, fixture)
					if profile.kind == "public" {
						if err := os.Chmod(profile.path, 0644); err != nil {
							t.Fatal(err)
						}
					}
				case "invalid":
					writeDiscoveryConfig(t, profile.path, "{")
				case "symlink":
					if err := privateDir(filepath.Dir(profile.path)); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(profile.path+".missing", profile.path); err != nil {
						t.Fatal(err)
					}
				}
			}
			args := []string{"hosts", "list", "--json"}
			switch tc.override {
			case "valid", "missing":
				args = append(args, "--config", override)
			case "empty":
				args = append(args, "--config=")
			}
			var out, stderr bytes.Buffer
			code := Run(t.Context(), args, &out, &stderr)
			if tc.wantError != "" {
				if code != 1 || out.Len() != 0 || !strings.Contains(stderr.String(), tc.wantError) {
					t.Fatalf("code=%d out=%s err=%s", code, &out, &stderr)
				}
				return
			}
			if code != 0 || !strings.Contains(out.String(), fmt.Sprintf(`"id":%q`, tc.want)) {
				t.Fatalf("code=%d out=%s err=%s", code, &out, &stderr)
			}
		})
	}
}

func TestKnownHostsDefaultsBesideProfile(t *testing.T) {
	profile := filepath.Join(t.TempDir(), "profile", "custom.json")
	writeDiscoveryConfig(t, profile, `{"requesterId":"test","identityFile":"~/identity"}`)
	c, err := loadConfig(profile)
	if err != nil || c.KnownHostsFile != filepath.Join(filepath.Dir(profile), "known_hosts") {
		t.Fatal(c.KnownHostsFile, err)
	}
}

func writeDiscoveryConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := privateDir(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}
