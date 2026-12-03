// Package pamroger implements Roger's macOS sudo authentication helper.
package pamroger

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/requester"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

const (
	configDir = "/private/etc/roger-pam"
	sockets   = "/private/var/db/roger-pam/run"
)

var identifier = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
var errConfig = errors.New("invalid Roger PAM configuration")

// Settings describes the validated public configuration used by Roger PAM.
type Settings struct {
	Version         int    `json:"v"`
	BrokerOrigin    string `json:"brokerOrigin"`
	RequesterID     string `json:"requesterId"`
	HostID          string `json:"hostId"`
	Agent           string `json:"agent"`
	RequesterUser   string `json:"requesterUser"`
	CallbackAccount string `json:"callbackAccount"`
	SSHPort         uint16 `json:"sshPort"`
	TimeoutSeconds  uint32 `json:"timeoutSeconds"`
	PhoneCA         string `json:"phoneCA"`
	HostKey         string `json:"hostKey"`
	ca, host        ssh.PublicKey
}

type config = Settings

func load() (config, error) {
	body, err := readProtected(configDir+"/config.json", 0, 0022, 8192)
	if err != nil {
		return config{}, err
	}
	return ParseSettings(body)
}

// ParseSettings checks a public configuration without loading the requester identity.
func ParseSettings(body []byte) (Settings, error) {
	var c Settings
	var err error
	if api.DecodeV1(body, &c) != nil {
		return c, errConfig
	}
	if err := requester.ValidateOrigin(c.BrokerOrigin); err != nil || !identifier.MatchString(c.RequesterID) ||
		!identifier.MatchString(c.HostID) || c.SSHPort == 0 || c.TimeoutSeconds < 30 || c.TimeoutSeconds > 300 {
		return c, errConfig
	}
	for _, name := range []string{c.Agent, c.RequesterUser, c.CallbackAccount} {
		if _, err := wire.ParseAccount(name); err != nil || name == "root" {
			return c, errConfig
		}
	}
	if c.Agent == c.RequesterUser || c.Agent == c.CallbackAccount || c.RequesterUser == c.CallbackAccount {
		return c, errConfig
	}
	c.ca, err = api.ParsePublicKey(c.PhoneCA)
	if err != nil || c.ca.Type() != ssh.KeyAlgoECDSA256 {
		return c, errConfig
	}
	c.host, err = api.ParsePublicKey(c.HostKey)
	if err != nil {
		return c, errConfig
	}
	return c, nil
}

// CheckInstallSettings validates a staged first-party configuration without
// opening any of the installed configuration or requester identity files.
func CheckInstallSettings(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return errConfig
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, 8193))
	if err != nil || len(body) > 8192 {
		return errConfig
	}
	settings, err := ParseSettings(body)
	if err != nil || settings.host.Type() != ssh.KeyAlgoED25519 {
		return errConfig
	}
	return nil
}

// Each ancestor must be root-owned and non-writable to other users. These
// absolute paths intentionally avoid the macOS /etc and /var symlinks.
func protectedDir(path string) error {
	for {
		var stat unix.Stat_t
		if err := unix.Lstat(path, &stat); err != nil || stat.Uid != 0 ||
			stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Mode&0022 != 0 {
			return errConfig
		}
		if path == "/" {
			return nil
		}
		path = filepath.Dir(path)
	}
}

func validHelperPath(path string) bool {
	var stat unix.Stat_t
	return filepath.IsAbs(path) && filepath.Clean(path) == path && filepath.Base(path) == "roger-pam" &&
		protectedDir(filepath.Dir(path)) == nil && unix.Lstat(path, &stat) == nil &&
		stat.Uid == 0 && stat.Mode&unix.S_IFMT == unix.S_IFREG &&
		stat.Mode&06022 == 0 && stat.Mode&0100 != 0
}

func readProtected(path string, owner uint32, disallowed uint16, max int64) ([]byte, error) {
	if err := protectedDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errConfig
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != owner ||
		stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&disallowed != 0 || stat.Size > max {
		return nil, errConfig
	}
	body, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil || int64(len(body)) > max {
		return nil, errConfig
	}
	return body, nil
}

// RequesterIdentity opens only the installed private identity after checking its
// ownership and protected directory chain. It performs no enrollment or writes.
func RequesterIdentity(uid uint32) (ssh.Signer, error) {
	identity, err := readProtected(configDir+"/requester/identity", uid, 0077, 8192)
	if err != nil {
		return nil, err
	}
	defer clear(identity)
	signer, err := ssh.ParsePrivateKey(identity)
	if err != nil || signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, errConfig
	}
	return signer, nil
}
