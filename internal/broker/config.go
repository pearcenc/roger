// Package broker owns the authenticated certificate and secret request queue.
package broker

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/apns"
)

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
var requestPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var errInvalid = api.ErrInvalid

type Config struct {
	BrokerID         string `json:"brokerId"`
	AdvertisedOrigin string `json:"advertisedOrigin"`
	Listen           string `json:"listen"`
	StateDir         string `json:"stateDir"`
	configDigest     string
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
		return c, fmt.Errorf("configuration: %w", err)
	}
	if err = api.Decode(b, &c); err != nil {
		return c, errors.New("configuration has invalid, duplicate or unknown fields")
	}
	if !idPattern.MatchString(c.BrokerID) {
		return c, errors.New("invalid brokerId")
	}
	if !validOrigin(c.AdvertisedOrigin) {
		return c, errors.New("invalid advertisedOrigin")
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return c, errors.New("invalid listen")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return c, errors.New("listen must be a loopback IP address")
	}
	if !filepath.IsAbs(c.StateDir) {
		return c, errors.New("stateDir must be absolute")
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
		if !apns.ValidIDs(c.APNS.TeamID, c.APNS.KeyID) || !filepath.IsAbs(c.APNS.KeyFile) {
			return c, errors.New("APNs requires valid teamId, keyId and absolute keyFile")
		}
	}
	c.configDigest = digest(b)
	return c, nil
}
func digest(b []byte) string {
	hash := sha256.Sum256(b)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(hash[:])
}
