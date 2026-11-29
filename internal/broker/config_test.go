package broker

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joshpearce/roger/internal/api"
)

func TestSingleBrokerConfig(t *testing.T) {
	b := setupBroker(t)
	path := filepath.Join(filepath.Dir(b.config.StateDir), "broker.json")
	body := encoded(t, b.config)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	config, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if config.configDigest != digest(body) {
		t.Fatal("config digest changed exact bytes")
	}
}

func TestSingleBrokerConfigRejectsInvalidInput(t *testing.T) {
	b := setupBroker(t)
	valid := string(encoded(t, b.config))
	for name, body := range map[string]string{
		"legacy hosts":            strings.Replace(valid, `"listen":`, `"hosts":[],"listen":`, 1),
		"legacy discovery":        strings.Replace(valid, `"listen":`, `"discovery":{"enabled":true},"listen":`, 1),
		"legacy config directory": strings.Replace(valid, `"listen":`, `"configDir":"/tmp","listen":`, 1),
		"bootstrap requesters":    strings.Replace(valid, `"listen":`, `"requesters":[],"listen":`, 1),
		"duplicate config member": strings.Replace(valid, `"listen":`, `"listen":"","listen":`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "broker.json")
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConfig(path); err == nil {
				t.Fatal("accepted invalid config")
			}
		})
	}
}

func FuzzBrokerConfigJSON(f *testing.F) {
	f.Add([]byte(`{"brokerId":"test","hosts":[]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		var config Config
		if len(body) > 65536 || api.Decode(body, &config) != nil {
			return
		}
	})
}

// Configuration validation must not create state, pair a phone or contact APNs.
func TestConfigValidateAdministration(t *testing.T) {
	b := setupBroker(t)
	b.config.StateDir = filepath.Join(filepath.Dir(b.config.StateDir), "unused-state")
	path := filepath.Join(filepath.Dir(b.config.StateDir), "validate.json")
	if err := os.WriteFile(path, encoded(t, b.config), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diagnostic bytes.Buffer
	if code := Run(t.Context(), []string{"config", "validate", "--config", path}, &out, &diagnostic); code != 0 || out.Len() != 0 || !strings.Contains(diagnostic.String(), "Configuration valid") {
		t.Fatal(code, &out, &diagnostic)
	}
	if _, err := os.Stat(b.config.StateDir); !os.IsNotExist(err) {
		t.Fatal("validation touched state", err)
	}
	for _, args := range [][]string{{"config"}, {"config", "unknown", "--config", path}, {"config", "validate", "--config", path, "extra"}, {"config", "validate"}} {
		if code := Run(t.Context(), args, &out, &diagnostic); code == 0 {
			t.Fatal("accepted invalid arguments", args)
		}
	}
	b.config.APNS.Enabled = true
	b.config.APNS.TeamID = "TEAM123456"
	b.config.APNS.KeyID = "KEY1234567"
	b.config.APNS.KeyFile = filepath.Join(filepath.Dir(path), "missing.p8")
	if err := os.WriteFile(path, encoded(t, b.config), 0600); err != nil {
		t.Fatal(err)
	}
	if code := Run(t.Context(), []string{"config", "validate", "--config", path}, &out, &diagnostic); code == 0 {
		t.Fatal("accepted unreadable APNs key")
	}
	if _, err := os.Stat(b.config.StateDir); !os.IsNotExist(err) {
		t.Fatal("failed validation touched state", err)
	}
}

func TestConfigValidationMatrix(t *testing.T) {
	b := setupBroker(t)
	for name, edit := range map[string]func(*Config){
		"brokerId":         func(c *Config) { c.BrokerID = "Bad" },
		"advertisedOrigin": func(c *Config) { c.AdvertisedOrigin = "http://broker.test" },
		"listen":           func(c *Config) { c.Listen = "0.0.0.0:8443" },
		"stateDir":         func(c *Config) { c.StateDir = "relative" },
		"limits":           func(c *Config) { c.Limits.PendingTotal = 0 },
		"log.level":        func(c *Config) { c.Log.Level = "trace" },
	} {
		t.Run(name, func(t *testing.T) {
			c := b.config
			edit(&c)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, encoded(t, c), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatal(err)
			}
		})
	}
	for _, mode := range []os.FileMode{0640, 0604, 0660, 0606} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, encoded(t, b.config), mode); err != nil {
			t.Fatal(err)
		}
		// Creation modes are filtered by the process umask. Set the exact
		// unsafe mode so this rejection case also runs under a private umask.
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil {
			t.Fatal("public config accepted", mode)
		}
	}
	for _, member := range []string{`"audit":{}`, `"onePasswordToken":"CANARY"`, `"configDir":"/tmp"`} {
		body := strings.Replace(string(encoded(t, b.config)), `"listen":`, member+`,"listen":`, 1)
		path := filepath.Join(t.TempDir(), "config.json")
		os.WriteFile(path, []byte(body), 0600)
		if _, err := LoadConfig(path); err == nil || strings.Contains(err.Error(), "CANARY") {
			t.Fatal(err)
		}
	}
}

func TestBrokerConfigFixtures(t *testing.T) {
	for _, category := range []string{"valid", "invalid"} {
		paths, err := filepath.Glob(filepath.Join("..", "..", "fixtures", "broker", category, "*.json"))
		if err != nil || len(paths) == 0 {
			t.Fatal("missing broker catalog", err)
		}
		for _, source := range paths {
			t.Run(category+"/"+filepath.Base(source), func(t *testing.T) {
				body, err := os.ReadFile(source)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(t.TempDir(), "broker.json")
				if err := os.WriteFile(path, body, 0600); err != nil {
					t.Fatal(err)
				}
				config, err := LoadConfig(path)
				if (err == nil) != (category == "valid") {
					t.Fatal(err)
				}
				if err == nil && config.configDigest != digest(body) {
					t.Fatal("digest changed exact bytes")
				}
			})
		}
	}
}
