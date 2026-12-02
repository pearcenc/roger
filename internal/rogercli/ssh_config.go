package rogercli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/joshpearce/roger/internal/cli"
	"github.com/joshpearce/roger/internal/wire"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

type nativeSSHLocation struct {
	Alias      string `json:"alias"`
	ConfigFile string `json:"configFile"`
}

func (e *commandEnvironment) nativeSSHConfigCommand() *cobra.Command {
	group := cli.Group("ssh-config", "Manage credentials for native OpenSSH tools")
	group.GroupID = "ssh"
	var account string
	init := &cobra.Command{
		Use: "init [USER@]HOST", Short: "Initialize a dedicated OpenSSH config and host alias",
		Example:           "roger ssh-config init storage-01 --account deploy",
		ValidArgsFunction: cobra.NoFileCompletions,
	}
	init.Flags().StringVar(&account, "account", "", "SSH login user")
	init.Args = func(cmd *cobra.Command, args []string) error {
		if len(args) != 1 || !validTargetArgument(args[0]) || cmd.ArgsLenAtDash() >= 0 {
			return errors.New("supply one configured [USER@]HOST")
		}
		if account != "" {
			if _, err := wire.ParseAccount(account); err != nil {
				return errors.New("supply a valid --account")
			}
		}
		return nil
	}
	init.RunE = func(_ *cobra.Command, args []string) error {
		profile, err := e.path()
		if err != nil {
			return err
		}
		c, err := loadConfig(profile)
		if err != nil {
			return err
		}
		location, err := initializeNativeSSHConfig(profile, c, args[0], account)
		if err != nil {
			return err
		}
		return json.NewEncoder(e.out).Encode(location)
	}
	group.AddCommand(init)
	group.AddCommand(e.nativeSSHRefreshCommand(), e.nativeStatusCommand(), e.nativeInstallCommand())
	return group
}

func initializeNativeSSHConfig(profile string, c config, arg, account string) (nativeSSHLocation, error) {
	hostID, target, account, err := selectSSHTarget(c, arg, account)
	if err != nil {
		return nativeSSHLocation{}, err
	}
	location, body, err := nativeSSHConfig(profile, c, hostID, target, account)
	if err != nil {
		return nativeSSHLocation{}, err
	}
	directory := filepath.Dir(location.ConfigFile)
	if err := privateDir(filepath.Dir(directory)); err != nil {
		return nativeSSHLocation{}, err
	}
	if err := privateDir(directory); err != nil {
		return nativeSSHLocation{}, err
	}
	if err := exclusiveWrite(location.ConfigFile, body); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return nativeSSHLocation{}, err
		}
		existing, err := readFile(location.ConfigFile, true)
		if err != nil || !bytes.Equal(existing, body) {
			return nativeSSHLocation{}, errors.New("OpenSSH config collision or changed target; move the old managed config aside before reinitializing")
		}
	}
	return location, registerNativeInclude(profile, location)
}

func nativeSSHConfig(profile string, c config, hostID string, target sshTarget, account string) (nativeSSHLocation, []byte, error) {
	if err := requireNativeHostPin(c.KnownHostsFile, hostID); err != nil {
		return nativeSSHLocation{}, nil, err
	}
	location := nativeLocation(profile, hostID, account)
	directory := filepath.Dir(location.ConfigFile)
	identityPath, err := sshConfigPath(filepath.Join(directory, "current", "identity"))
	if err != nil {
		return nativeSSHLocation{}, nil, err
	}
	knownHosts, err := sshConfigPath(c.KnownHostsFile)
	if err != nil {
		return nativeSSHLocation{}, nil, err
	}
	var body strings.Builder
	fmt.Fprintf(&body, "# Roger managed OpenSSH config\nHost %s\n    HostName %s\n    Port %d\n    User %s\n    IdentityFile %s\n    ForwardAgent no\n    UpdateHostKeys no\n",
		location.Alias, target.Address, target.Port, account, identityPath)
	for _, option := range sshConnectionOptions(hostID, knownHosts) {
		fmt.Fprintf(&body, "    %s\n", option)
	}
	return location, []byte(body.String()), nil
}

func nativeLocation(profile, hostID, account string) nativeSSHLocation {
	digest := sha256.Sum256([]byte(profile + "\x00" + hostID + "\x00" + account))
	alias := fmt.Sprintf("roger-%s-%x", hostID, digest[:12])
	directory := filepath.Join(filepath.Dir(profile), "ssh-config", alias)
	return nativeSSHLocation{Alias: alias, ConfigFile: filepath.Join(directory, "config")}
}

func sshConfigPath(path string) (string, error) {
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\\\"") || strings.Contains(path, "${") ||
		strings.ContainsFunc(path, unicode.IsControl) {
		return "", errors.New("path cannot be represented safely in OpenSSH config")
	}
	return "\"" + strings.ReplaceAll(path, "%", "%%") + "\"", nil
}

func requireNativeHostPin(path, hostID string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return errors.New("knownHostsFile is missing or writable by group/other")
	}
	data, err := readFile(path, false)
	if err != nil {
		return err
	}
	return checkNativeHostPin(data, hostID)
}

func checkNativeHostPin(data []byte, hostID string) error {
	pinned := false
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		marker, hosts, _, _, _, err := ssh.ParseKnownHosts(line)
		if err != nil || (marker != "" && marker != "revoked") {
			return errors.New("knownHostsFile must contain literal host keys and optional revocations")
		}
		for _, host := range hosts {
			if !idPattern.MatchString(host) {
				return errors.New("knownHostsFile must pin literal Roger host IDs")
			}
		}
		pinned = pinned || marker == "" && slices.Contains(hosts, hostID)
	}
	if pinned {
		return nil
	}
	return errors.New("knownHostsFile has no explicit host key for this target ID")
}
