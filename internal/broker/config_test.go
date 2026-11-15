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
	registry, err := registryFromConfig(config)
	if err != nil || len(registry.Hosts) != 1 || registry.ManifestDigest != digest(body) {
		t.Fatal(registry, err)
	}
	// No sibling inventory or requester file is created or required.
	for _, name := range []string{"hosts.json", "requesters.json"} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(path), name)); !os.IsNotExist(err) {
			t.Fatal(name, err)
		}
	}
	// A running registry is a startup snapshot; editing config takes effect on reload.
	changed := b.config
	changed.Hosts = append([]api.Host(nil), changed.Hosts...)
	changed.Hosts[0].Address = "other.example"
	if err = os.WriteFile(path, encoded(t, changed), 0600); err != nil {
		t.Fatal(err)
	}
	if registry.Hosts["test-host"].Address != "127.0.0.1" {
		t.Fatal("running inventory changed")
	}
	config, err = LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := registryFromConfig(config)
	if err != nil || reloaded.Hosts["test-host"].Address != "other.example" || reloaded.ManifestDigest == registry.ManifestDigest {
		t.Fatal(reloaded, err)
	}
}

func TestDiscoveryConfigDefaultsAndStrictFields(t *testing.T) {
	b := setupBroker(t)
	path := filepath.Join(filepath.Dir(b.config.StateDir), "catalog-config.json")
	base := string(encoded(t, b.config))
	for _, tc := range []struct {
		fragment         string
		enabled, invalid bool
	}{
		{"", false, false},
		{`"discovery":{"enabled":true},`, true, false},
		{`"discovery":{"enabled":false},`, false, false},
		{`"discovery":{"enabled":true,"unexpected":true},`, false, true},
	} {
		body := strings.Replace(base, `"discovery":{"enabled":false},`, "", 1)
		body = strings.Replace(body, `"hosts":`, tc.fragment+`"hosts":`, 1)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := LoadConfig(path)
		if (err != nil) != tc.invalid || (err == nil && c.Discovery.Enabled != tc.enabled) {
			t.Fatal("discovery configuration", tc, err)
		}
	}
}

func TestSingleBrokerConfigRejectsInvalidInput(t *testing.T) {
	b := setupBroker(t)
	valid := string(encoded(t, b.config))
	for name, body := range map[string]string{
		"legacy config directory": strings.Replace(valid, `"hosts":`, `"configDir":"/tmp","hosts":`, 1),
		"bootstrap requesters":    strings.Replace(valid, `"hosts":`, `"requesters":[],"hosts":`, 1),
		"missing hosts":           strings.Replace(valid, `"hosts":`, `"removedHosts":`, 1),
		"null hosts":              strings.Replace(valid, `"hosts":[`, `"hosts":null,"extra":[`, 1),
		"unknown host member":     strings.Replace(valid, `"id":"test-host"`, `"id":"test-host","extra":true`, 1),
		"invalid port":            strings.Replace(valid, `"port":2222`, `"port":0`, 1),
		"invalid fingerprint":     strings.Replace(valid, b.config.Hosts[0].CAFingerprint, "SHA256:invalid", 1),
		"duplicate config member": strings.Replace(valid, `"hosts":`, `"hosts":[],"hosts":`, 1),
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
	for _, hosts := range [][]api.Host{nil, {b.config.Hosts[0], b.config.Hosts[0]}} {
		config := b.config
		config.Hosts = hosts
		if _, err := registryFromConfig(config); err == nil {
			t.Fatal("accepted missing or duplicate hosts")
		}
	}
	// An explicit empty inventory is useful while preparing a fresh service.
	config := b.config
	config.Hosts = []api.Host{}
	if _, err := registryFromConfig(config); err != nil {
		t.Fatal(err)
	}
	// Omitted fingerprints are resolved from durable state, including before pairing.
	config.Hosts = append([]api.Host(nil), b.config.Hosts...)
	config.Hosts[0].CAFingerprint = ""
	path := filepath.Join(t.TempDir(), "broker.json")
	if err := os.WriteFile(path, encoded(t, config), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	// An omitted account list permits any valid account; an empty one permits none.
	if !accountAllowed(nil, "agent") || accountAllowed(new([]string), "agent") {
		t.Fatal("account restrictions changed")
	}
}

func FuzzBrokerConfigJSON(f *testing.F) {
	f.Add([]byte(`{"brokerId":"test","hosts":[]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		var config Config
		if len(body) > 65536 || api.Decode(body, &config) != nil {
			return
		}
		_, _ = registryFromConfig(config)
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
		"hosts":            func(c *Config) { c.Hosts = nil },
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
	for name, edit := range map[string]func(*api.Host){
		"kind": func(h *api.Host) { h.Kind = "vault" }, "address": func(h *api.Host) { h.Address = "" },
		"address option": func(h *api.Host) { h.Address = "-bad" }, "address control": func(h *api.Host) { h.Address = "host\nname" },
		"id": func(h *api.Host) { h.ID = "Bad" }, "port": func(h *api.Host) { h.Port = 65536 },
		"accounts": func(h *api.Host) { h.Accounts = &[]string{"bad account"} }, "duplicate accounts": func(h *api.Host) { h.Accounts = &[]string{"agent", "agent"} },
	} {
		t.Run("host/"+name, func(t *testing.T) {
			c := b.config
			c.Hosts = append([]api.Host(nil), c.Hosts...)
			edit(&c.Hosts[0])
			if _, err := registryFromConfig(c); err == nil {
				t.Fatal("invalid host accepted")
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
		body := strings.Replace(string(encoded(t, b.config)), `"hosts":`, member+`,"hosts":`, 1)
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
