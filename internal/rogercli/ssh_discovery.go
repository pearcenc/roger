package rogercli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/joshpearce/roger/internal/sshcert"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

type nativeState struct {
	nativeSSHLocation
	State       string `json:"state"`
	Next        string `json:"next,omitempty"`
	ValidBefore uint64 `json:"validBefore,omitempty"`
}

func (e *commandEnvironment) nativeStatusCommand() *cobra.Command {
	var account string
	cmd := &cobra.Command{Use: "status [USER@]HOST", Short: "Inspect the local native SSH credential", Example: "roger ssh-config status deploy@storage --json", Args: cobra.ExactArgs(1)}
	cmd.Flags().StringVar(&account, "account", "", "SSH login user")
	asJSON := cmd.Flags().Bool("json", true, "emit JSON (disable for a short status line)")
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		profile, err := e.path()
		if err != nil {
			return err
		}
		c, err := loadConfig(profile)
		if err != nil {
			return err
		}
		id, t, account, err := selectSSHTarget(c, args[0], account)
		if err != nil {
			return err
		}
		state := inspectNative(profile, c, id, t, account, time.Now())
		if *asJSON {
			return json.NewEncoder(e.out).Encode(state)
		}
		_, err = fmt.Fprintln(e.out, strings.TrimSpace(state.Alias+" "+state.State+" "+state.Next))
		return err
	}
	return cmd
}

func inspectNative(profile string, c config, id string, t sshTarget, account string, now time.Time) nativeState {
	loc := nativeLocation(profile, id, account)
	r := nativeState{nativeSSHLocation: loc, State: "invalid", Next: "check host pin and managed config; run ssh-config init"}
	_, expected, err := nativeSSHConfig(profile, c, id, t, account)
	if err != nil {
		return r
	}
	data, err := readFile(loc.ConfigFile, true)
	if errors.Is(err, os.ErrNotExist) {
		r.State = "missing"
		r.Next = "ssh-config init"
		return r
	}
	dir := filepath.Dir(loc.ConfigFile)
	if err != nil || !bytes.Equal(data, expected) || checkPrivateDir(dir) != nil || checkPrivateDir(filepath.Dir(dir)) != nil {
		return r
	}
	r.Next = "ssh-config refresh"
	gen, err := os.Readlink(filepath.Join(dir, "current"))
	if errors.Is(err, os.ErrNotExist) {
		r.State = "missing"
		return r
	}
	if err != nil || !isNativeGeneration(gen) {
		return r
	}
	path := filepath.Join(dir, gen)
	if checkPrivateDir(path) != nil {
		return r
	}
	private, err := readFile(filepath.Join(path, "identity"), true)
	if err != nil {
		return r
	}
	signer, err := ssh.ParsePrivateKey(private)
	clear(private)
	if err != nil {
		return r
	}
	raw, err := readFile(filepath.Join(path, "identity-cert.pub"), true)
	if err != nil {
		return r
	}
	associated, err := readFile(filepath.Join(path, "identity.pub"), true)
	if err != nil || !bytes.Equal(raw, associated) {
		return r
	}
	metadata, err := readFile(filepath.Join(path, "publication.json"), true)
	var receipt publication
	if err != nil || json.Unmarshal(metadata, &receipt) != nil || receipt != (publication{c.BrokerURL, c.RequesterID, sha256.Sum256(raw)}) {
		return r
	}
	cert, err := sshcert.ParseText(string(raw))
	if err != nil || !bytes.Equal(cert.Key.Marshal(), signer.PublicKey().Marshal()) || len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != id+":"+account || cert.KeyId != "roger:"+strings.TrimPrefix(gen, nativeGenerationPrefix) {
		return r
	}
	r.ValidBefore = cert.ValidBefore
	switch n := uint64(now.Unix()); {
	case n < cert.ValidAfter:
		return r
	case n >= cert.ValidBefore:
		r.State = "expired"
	default:
		r.State = "usable"
		r.Next = ""
	}
	return r
}

func includeDirectory(profile string) string {
	hash := sha256.Sum256([]byte(profile))
	return filepath.Join(filepath.Dir(profile), "ssh-config", fmt.Sprintf("includes-%x", hash[:12]))
}

func registerNativeInclude(profile string, location nativeSSHLocation) error {
	dir := includeDirectory(profile)
	if err := privateDir(dir); err != nil {
		return err
	}
	path, err := sshConfigPath(location.ConfigFile)
	if err != nil {
		return err
	}
	snippet := []byte(fmt.Sprintf("Host %s\n    Tag roger-native\n    Include %s\n", location.Alias, path))
	if strings.ContainsAny(location.ConfigFile, "*?[]%") {
		return nil
	}
	file := filepath.Join(dir, location.Alias+".conf")
	if err = exclusiveWrite(file, snippet); err != nil {
		existing, readErr := readFile(file, true)
		if !errors.Is(err, os.ErrExist) || readErr != nil || !bytes.Equal(existing, snippet) {
			return errors.New("managed OpenSSH Include entry conflicts with existing file")
		}
	}
	return nil
}

type initializedAlias struct {
	nativeSSHLocation
	Account string `json:"account"`
}

// Discover older configs by verifying their profile/account alias and full contents.
func initializedAliases(profile string, c config) (map[string][]initializedAlias, error) {
	result := map[string][]initializedAlias{}
	parent := filepath.Dir(includeDirectory(profile))
	entries, err := os.ReadDir(parent)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "roger-") {
			continue
		}
		path := filepath.Join(parent, entry.Name(), "config")
		data, err := readFile(path, true)
		if err != nil {
			continue
		}
		var id, account string
		for line := range strings.SplitSeq(string(data), "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
			switch k {
			case "User":
				account = v
			case "HostKeyAlias":
				id = v
			}
			if v, ok := strings.CutPrefix(k, "HostKeyAlias="); ok {
				id = v
			}
		}
		t, exists := c.SSHTargets[id]
		if !exists || nativeLocation(profile, id, account).ConfigFile != path {
			continue
		}
		loc, expected, err := nativeSSHConfig(profile, c, id, t, account)
		if err != nil || !bytes.Equal(expected, data) {
			continue
		}
		result[id] = append(result[id], initializedAlias{loc, account})
	}
	return result, nil
}

func (e *commandEnvironment) nativeInstallCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "install", Short: "Install a profile-scoped Include for ordinary OpenSSH", Example: "roger ssh-config install", Args: cobra.NoArgs}
	printOnly := cmd.Flags().Bool("print-include", false, "print the declarative Include without modifying files")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		profile, err := e.path()
		if err != nil {
			return err
		}
		c, err := loadConfig(profile)
		if err != nil {
			return err
		}
		line, err := profileInclude(profile)
		if err != nil {
			return err
		}
		if *printOnly {
			_, err = fmt.Fprint(e.out, line)
			return err
		}
		registry := includeDirectory(profile)
		if err := privateDir(filepath.Dir(registry)); err != nil {
			return err
		}
		if err := privateDir(registry); err != nil {
			return err
		}
		aliases, err := initializedAliases(profile, c)
		if err != nil {
			return err
		}
		for _, group := range aliases {
			for _, a := range group {
				if err := registerNativeInclude(profile, a.nativeSSHLocation); err != nil {
					return err
				}
			}
		}
		path, err := expand("~/.ssh/config")
		if err != nil {
			return err
		}
		return installNativeInclude(cmd.Context(), profile, path)
	}
	return cmd
}

func profileInclude(profile string) (string, error) {
	dir := includeDirectory(profile)
	if strings.ContainsAny(dir, "*?[]%") {
		return "", errors.New("profile path contains an OpenSSH glob or token")
	}
	pattern, err := sshConfigPath(filepath.Join(dir, "*.conf"))
	if err != nil {
		return "", err
	}
	return "Include " + pattern + "\n", nil
}
func installNativeInclude(ctx context.Context, profile, path string) error {
	// Parse a fixed, isolated config; never evaluate user Match exec directives.
	probe := exec.CommandContext(ctx, "ssh", "-G", "-F", "/dev/stdin", "roger-capability-check")
	probe.Stdin = strings.NewReader("Tag roger-native\nMatch !tagged roger-native\n")
	if err := probe.Run(); err != nil {
		return errors.New("ssh-config install requires OpenSSH with Tag and Match tagged support; use ssh -F with the alias config")
	}

	line, err := profileInclude(profile)
	if err != nil {
		return err
	}
	legacy := path + ".before-roger"
	fallback, err := sshConfigPath(legacy)
	if err != nil {
		return err
	}
	// OpenSSH accumulates IdentityFile even after an earlier Host matched.
	// Conditional inclusion isolates the previous config, including Host *.
	guard := "Match !tagged roger-native\n    Include " + fallback + "\n"
	advice := fmt.Errorf("managed SSH config: declare %s first and put existing SSH settings in a separate file included under Match !tagged roger-native", strings.TrimSpace(line))
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return advice
	}
	info, err := os.Lstat(filepath.Dir(path))
	if err != nil || !info.IsDir() || !owned(info) || info.Mode().Perm()&0022 != 0 {
		return advice
	}
	lock, err := lockDirectory(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer lock.Close()
	data, err := mutableFile(path)
	if err != nil {
		return advice
	}
	const header = "# Roger managed Includes\n"
	if bytes.HasPrefix(data, []byte(header)) {
		prefix, ok := strings.CutSuffix(strings.TrimPrefix(string(data), header), guard)
		if !ok {
			return errors.New("edited Roger Include wrapper; inspect before installing")
		}
		for directive := range strings.SplitSeq(strings.TrimSuffix(prefix, "\n"), "\n") {
			if !strings.HasPrefix(directive, "Include \"") || !strings.HasSuffix(directive, "/*.conf\"") {
				return errors.New("unexpected directive in Roger Include wrapper")
			}
		}
		if strings.Contains("\n"+prefix, "\n"+line) {
			return nil
		}
		return atomicWrite(path, append([]byte(header+line), data[len(header):]...))
	}
	if len(data) == 0 {
		if _, err := os.Lstat(legacy); !errors.Is(err, os.ErrNotExist) {
			return errors.New("config.before-roger already exists; resolve before installing")
		}
	}
	if len(data) > 0 {
		if err = exclusiveWrite(legacy, data); err != nil {
			previous, e := readFile(legacy, true)
			if e != nil || !bytes.Equal(previous, data) {
				return errors.New("existing config.before-roger differs; resolve before installing")
			}
		}
	}
	return atomicWrite(path, []byte(header+line+guard))
}
