package rogercli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/cli"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

type listedHost struct {
	ID string `json:"id"`
	sshTarget
	DefaultAccount string             `json:"defaultAccount"`
	Aliases        []initializedAlias `json:"aliases,omitempty"`
}

func (e *commandEnvironment) hostsCommand() *cobra.Command {
	group := cli.Group("hosts", "Discover and add targets in the selected requester profile")
	group.GroupID = "ssh"
	list := &cobra.Command{Use: "list", Short: "List configured SSH targets without contacting a host", Example: "roger hosts list --json", Args: cobra.NoArgs}
	asJSON := list.Flags().Bool("json", true, "emit JSON (disable for a short target listing)")
	list.RunE = func(_ *cobra.Command, _ []string) error {
		profile, err := e.path()
		if err != nil {
			return err
		}
		c, err := loadConfig(profile)
		if err != nil {
			return err
		}
		aliases, err := initializedAliases(profile, c)
		if err != nil {
			return err
		}
		result := []listedHost{}
		for _, id := range slices.Sorted(maps.Keys(c.SSHTargets)) {
			_, target, account, err := selectSSHTarget(c, id, "")
			if err != nil {
				return err
			}
			if len(target.SourceAddresses) == 0 {
				target.SourceAddresses = c.SourceAddresses[id]
			}
			h := listedHost{ID: id, sshTarget: target, DefaultAccount: account}
			h.Aliases = aliases[id]
			result = append(result, h)
		}
		if *asJSON {
			return json.NewEncoder(e.out).Encode(result)
		}
		for _, h := range result {
			if _, err := fmt.Fprintf(e.out, "%s\t%s:%d\t%s\n", h.ID, h.Address, h.Port, h.DefaultAccount); err != nil {
				return err
			}
		}
		return nil
	}
	var t sshTarget
	var publicKey string
	add := &cobra.Command{Use: "add HOST", Short: "Add a target and explicitly verified public host key", Example: "roger hosts add storage --address storage.example --account deploy --source 192.0.2.1/32 --host-key 'ssh-ed25519 AAAA…'", Args: cobra.ExactArgs(1)}
	add.Flags().StringVar(&t.Address, "address", "", "SSH destination address")
	add.Flags().IntVar(&t.Port, "port", 22, "SSH destination port")
	add.Flags().StringVar(&t.Account, "account", "", "default SSH login user")
	add.Flags().StringArrayVar(&t.SourceAddresses, "source", nil, "default canonical source CIDR (repeatable)")
	add.Flags().StringVar(&publicKey, "host-key", "", "operator-verified public host key in authorized_keys format")
	add.RunE = func(_ *cobra.Command, args []string) error {
		profile, err := e.path()
		if err != nil {
			return err
		}
		if err := addHost(profile, args[0], t, publicKey); err != nil {
			return err
		}
		_, err = fmt.Fprintf(e.out, "Target configured. Run roger ssh-config init %s with the same requester profile.\n", args[0])
		return err
	}
	group.AddCommand(list, add)
	return group
}

func lockDirectory(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("directory is busy; retry after the other update finishes")
	}
	return f, nil
}

func mutableFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !owned(info) || info.Mode().Perm()&0222 != 0200 {
		return nil, errors.New("file is managed, read-only or not exclusively owner-writable")
	}
	return readFile(path, false)
}

func addHost(profile, id string, t sshTarget, publicKey string) error {
	if !idPattern.MatchString(id) {
		return errors.New("invalid host ID")
	}
	if err := t.validate(); err != nil {
		return err
	}
	key, err := api.ParsePublicKey(strings.TrimSpace(publicKey))
	if err != nil {
		return errors.New("invalid public host key")
	}

	lock, err := lockDirectory(filepath.Dir(profile))
	if err != nil {
		return err
	}
	defer lock.Close()
	c, err := loadConfig(profile)
	if err != nil {
		return err
	}
	if profile == c.KnownHostsFile {
		return errors.New("profile and known hosts paths must differ")
	}
	if other := filepath.Dir(c.KnownHostsFile); other != filepath.Dir(profile) {
		pinsLock, err := lockDirectory(other)
		if err != nil {
			return err
		}
		defer pinsLock.Close()
	}
	raw, err := mutableFile(profile)
	if err != nil {
		return err
	}
	var record map[string]json.RawMessage
	if err = json.Unmarshal(raw, &record); err != nil {
		return err
	}
	if other, ok := c.SSHTargets[id]; ok && (other.Address != t.Address || other.Port != t.Port || other.Account != t.Account || other.SourcePreserving != t.SourcePreserving || !slices.Equal(other.SourceAddresses, t.SourceAddresses)) {
		return errors.New("target already exists with different settings")
	}
	pins, err := readFile(c.KnownHostsFile, false)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	matched := false
	for line := range bytes.SplitSeq(pins, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		marker, hosts, existing, _, _, err := ssh.ParseKnownHosts(line)
		if err != nil {
			return errors.New("invalid known hosts entry")
		}
		if slices.Contains(hosts, id) {
			if marker != "" || !bytes.Equal(existing.Marshal(), key.Marshal()) {
				return errors.New("target has conflicting or revoked host trust")
			}
			matched = true
		}
	}
	if !matched {
		pins = append(append(pins, '\n'), []byte(id+" "+string(ssh.MarshalAuthorizedKey(key)))...)
	}
	if err = checkNativeHostPin(pins, id); err != nil {
		return err
	}
	if len(pins) > 65536 {
		return errors.New("known hosts file too large")
	}
	if c.SSHTargets == nil {
		c.SSHTargets = map[string]sshTarget{}
	}
	_, exists := c.SSHTargets[id]
	c.SSHTargets[id] = t
	targets, err := json.Marshal(c.SSHTargets)
	if err != nil {
		return err
	}
	record["sshTargets"] = targets
	updated, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	updated = append(updated, '\n')
	if len(updated) > 65536 {
		return errors.New("updated profile too large")
	}
	// Publish trust first. An interrupted write can be retried with the same pin.
	if matched {
		if err := requireNativeHostPin(c.KnownHostsFile, id); err != nil {
			return err
		}
	} else {
		if _, err := mutableFile(c.KnownHostsFile); err != nil {
			return err
		}
		if err = atomicWrite(c.KnownHostsFile, pins); err != nil {
			return err
		}
	}
	if exists {
		return nil
	}
	return atomicWrite(profile, updated)
}
