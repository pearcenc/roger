// Package broker owns the authenticated SSH certificate request queue.
package broker

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
var requestPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var errInvalid = api.ErrInvalid

type Config struct {
	BrokerID         string `json:"brokerId"`
	AdvertisedOrigin string `json:"advertisedOrigin"`
	Listen           string `json:"listen"`
	StateDir         string `json:"stateDir"`
	ConfigDir        string `json:"configDir"`
	Limits           struct {
		PendingPerRequester int `json:"pendingPerRequester"`
		PendingTotal        int `json:"pendingTotal"`
		CreatePerMinute     int `json:"createPerMinute"`
	} `json:"limits"`
	APNS struct {
		Enabled bool   `json:"enabled"`
		TeamID  string `json:"teamId,omitempty"`
		KeyID   string `json:"keyId,omitempty"`
		KeyFile string `json:"keyFile,omitempty"`
	} `json:"apns"`
	Log struct {
		Level string `json:"level"`
	} `json:"log"`
}
type access struct {
	Host     string    `json:"host"`
	Accounts *[]string `json:"accounts,omitempty"`
}
type requester struct {
	ID        string   `json:"id"`
	PublicKey string   `json:"publicKey"`
	Access    []access `json:"access"`
}
type Registry struct {
	Hosts          map[string]api.Host
	Requesters     map[string]requester
	Keys           map[string]ssh.PublicKey
	ManifestDigest string
	RegistryDigest string
}

func private(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Getuid()) || info.Mode().Perm()&0077 != 0 || info.IsDir() != directory || (!directory && !info.Mode().IsRegular()) {
		return errors.New("private owner-only path required")
	}
	return nil
}
func boundedFile(path string, protect bool) ([]byte, error) {
	if !protect {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (owner.Uid != 0 && owner.Uid != uint32(os.Getuid())) || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
			return nil, errors.New("configuration must not be writable by group or other")
		}
	}
	if protect {
		if err := private(path, false); err != nil {
			return nil, err
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 65536 {
		return nil, errInvalid
	}
	return os.ReadFile(path)
}
func validOrigin(origin string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.Hostname() != "" && u.User == nil && u.Path == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.String() == origin
}
func LoadConfig(path string) (Config, error) {
	var c Config
	b, err := boundedFile(path, true)
	if err != nil {
		return c, err
	}
	if err = api.Decode(b, &c); err != nil {
		return c, err
	}
	if !idPattern.MatchString(c.BrokerID) || !validOrigin(c.AdvertisedOrigin) {
		return c, errors.New("invalid brokerId or advertisedOrigin")
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return c, errors.New("invalid listen")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return c, errors.New("listen must be a loopback IP address")
	}
	if !filepath.IsAbs(c.StateDir) || !filepath.IsAbs(c.ConfigDir) {
		return c, errors.New("stateDir and configDir must be absolute")
	}
	if c.Limits.PendingPerRequester < 1 || c.Limits.PendingTotal < 1 || c.Limits.CreatePerMinute < 1 {
		return c, errors.New("limits must be positive")
	}
	switch c.Log.Level {
	case "", "debug", "info", "warn", "error":
	default:
		return c, errors.New("invalid log.level")
	}
	if c.APNS.Enabled {
		return c, errors.New("APNs is not implemented in the certificate milestone")
	}
	return c, nil
}
func digest(b []byte) string {
	hash := sha256.Sum256(b)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(hash[:])
}
func accountAllowed(accounts *[]string, account string) bool {
	if accounts == nil {
		return true
	}
	for _, a := range *accounts {
		if a == account {
			return true
		}
	}
	return false
}
func validateAccounts(accounts *[]string) error {
	if accounts == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, a := range *accounts {
		if _, err := wire.ParseAccount(a); err != nil || seen[a] {
			return errInvalid
		}
		seen[a] = true
	}
	return nil
}
func LoadRegistry(directory string) (Registry, error) {
	registry := Registry{Hosts: map[string]api.Host{}, Requesters: map[string]requester{}, Keys: map[string]ssh.PublicKey{}}
	manifest, err := boundedFile(filepath.Join(directory, "hosts.json"), false)
	if err != nil {
		return registry, err
	}
	var m struct {
		Version int        `json:"version"`
		Hosts   []api.Host `json:"hosts"`
	}
	if api.Decode(manifest, &m) != nil || m.Version != 1 {
		return registry, errors.New("invalid hosts.json")
	}
	for _, h := range m.Hosts {
		if !idPattern.MatchString(h.ID) || registry.Hosts[h.ID].ID != "" || h.Kind != "ssh" || h.Address == "" || h.Address[0] == '-' || h.Port < 1 || h.Port > 65535 || validateAccounts(h.Accounts) != nil {
			return registry, errors.New("invalid SSH host in hosts.json")
		}
		for _, r := range h.Address {
			if r <= 32 || r == 127 {
				return registry, errInvalid
			}
		}
		if len(h.CAFingerprint) != 50 || h.CAFingerprint[:7] != "SHA256:" {
			return registry, errInvalid
		}
		raw, err := base64.RawStdEncoding.Strict().DecodeString(h.CAFingerprint[7:])
		if err != nil || len(raw) != 32 {
			return registry, errInvalid
		}
		registry.Hosts[h.ID] = h
	}
	body, err := boundedFile(filepath.Join(directory, "requesters.json"), false)
	if err != nil {
		return registry, err
	}
	var r struct {
		Version    int         `json:"version"`
		Requesters []requester `json:"requesters"`
	}
	if api.Decode(body, &r) != nil || r.Version != 1 {
		return registry, errors.New("invalid requesters.json")
	}
	for _, r := range r.Requesters {
		if !idPattern.MatchString(r.ID) || registry.Requesters[r.ID].ID != "" {
			return registry, errInvalid
		}
		key, err := api.ParsePublicKey(r.PublicKey)
		if err != nil || key.Type() != ssh.KeyAlgoED25519 {
			return registry, errInvalid
		}
		fingerprint := ssh.FingerprintSHA256(key)
		if registry.Keys[fingerprint] != nil {
			return registry, errInvalid
		}
		seen := map[string]bool{}
		for _, a := range r.Access {
			h, ok := registry.Hosts[a.Host]
			if !ok || seen[a.Host] || validateAccounts(a.Accounts) != nil {
				return registry, errInvalid
			}
			seen[a.Host] = true
			if a.Accounts != nil {
				for _, account := range *a.Accounts {
					if !accountAllowed(h.Accounts, account) {
						return registry, errInvalid
					}
				}
			}
		}
		registry.Requesters[r.ID] = r
		registry.Keys[fingerprint] = key
	}
	registry.ManifestDigest = digest(manifest)
	registry.RegistryDigest = digest(body)
	return registry, nil
}
