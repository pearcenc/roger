package rogercli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/joshpearce/roger/internal/cli"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

type nativeSSHRefresh struct {
	nativeSSHLocation
	root      *os.Root
	directory *os.File
}

type nativeSSHReady struct {
	nativeSSHLocation
	State       string `json:"state"`
	RequestID   string `json:"requestId"`
	ValidBefore uint64 `json:"validBefore"`
}

func (e *commandEnvironment) nativeSSHRefreshCommand() *cobra.Command {
	var options requestOptions
	command := requestCommand("refresh", &options)
	command.Use = "refresh [USER@]HOST"
	command.Short = "Publish a phone-approved certificate for an initialized OpenSSH alias"
	command.Example = "roger ssh-config refresh storage-01 --account deploy --source 192.0.2.10/32 --reason Maintenance"
	command.RunE = func(cmd *cobra.Command, args []string) error {
		profile, err := e.path()
		if err != nil {
			return err
		}
		c, runtime, err := e.load(true)
		if err != nil {
			return err
		}
		client, err := newBrokerClient(c)
		if err != nil {
			return err
		}
		return cli.Exit(refreshNativeSSH(cmd.Context(), profile, c, runtime, args[0], options, e.out, e.stderr, client))
	}
	return command
}

func refreshNativeSSH(ctx context.Context, profile string, c config, runtime, arg string, options requestOptions,
	out, stderr io.Writer, client *brokerClient) int {
	id, target, account, err := selectSSHTarget(c, arg, options.account)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "roger:", err)
		return 1
	}
	scope, err := openNativeSSHRefresh(profile, c, id, target, account)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "roger:", err)
		return 1
	}
	defer scope.root.Close()
	defer scope.directory.Close()
	options.account = account
	options.native = scope
	return onlineRequest(ctx, c, runtime, "refresh", id, options, out, stderr, client)
}

func openNativeSSHRefresh(profile string, c config, id string, target sshTarget, account string) (*nativeSSHRefresh, error) {
	location, expected, err := nativeSSHConfig(profile, c, id, target, account)
	if err != nil {
		return nil, err
	}
	path := filepath.Dir(location.ConfigFile)
	if err := checkPrivateDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("initialize the alias with roger ssh-config init: %w", err)
	}
	if err := checkPrivateDir(path); err != nil {
		return nil, fmt.Errorf("initialize the alias with roger ssh-config init: %w", err)
	}
	current, err := readFile(location.ConfigFile, true)
	if err != nil || !bytes.Equal(current, expected) {
		return nil, errors.New("managed OpenSSH config is missing or changed; check roger ssh-config init")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	directory, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	// One operation owns an alias through approval and publication. A duplicate
	// invocation fails before it adds another approval to the phone's queue.
	if err := unix.Flock(int(directory.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = directory.Close()
		_ = root.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.New("an SSH credential refresh is already running for this alias")
		}
		return nil, fmt.Errorf("lock the managed OpenSSH config: %w", err)
	}
	return &nativeSSHRefresh{nativeSSHLocation: location, root: root, directory: directory}, nil
}

// Record exactly which verified certificate was published for this requester.
type publication struct {
	Origin      string   `json:"origin"`
	Requester   string   `json:"requester"`
	Certificate [32]byte `json:"certificateSHA256"`
}

func finishNativeSSHRefresh(ctx context.Context, client *brokerClient, scope *nativeSSHRefresh, r request, ca string, validBefore uint64,
	private, certificate []byte, out, stderr io.Writer) int {
	// Check the enrollment and CA again after waiting for the approval.
	authority, err := currentAuthority(ctx, client)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "roger:", err)
		return 5
	}
	if authority != ca {
		_, _ = fmt.Fprintln(stderr, "roger: paired CA changed during SSH credential refresh")
		return 4
	}
	if err := scope.publish(ctx, r.RequestID, validBefore, private, certificate, publication{client.origin, r.RequesterID, sha256.Sum256(certificate)}); err != nil {
		_, _ = fmt.Fprintln(stderr, "roger:", err)
		if errors.Is(err, errNativeCertificateExpired) {
			return 3
		}
		return 1
	}
	if err := scope.removeOldGenerations(r.RequestID); err != nil {
		_, _ = fmt.Fprintln(stderr, "roger: could not remove older managed SSH credentials:", err)
	}
	result := nativeSSHReady{nativeSSHLocation: scope.nativeSSHLocation, State: "ready", RequestID: r.RequestID, ValidBefore: validBefore}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return 1
	}
	return 0
}

const nativeGenerationPrefix = "credential-"

var errNativeCertificateExpired = errors.New("certificate expired before publication")

func isNativeGeneration(name string) bool {
	id, ok := strings.CutPrefix(name, nativeGenerationPrefix)
	return ok && requestPattern.MatchString(id)
}

// The config points through current; only the rename can make a staged
// generation visible to SSH.
func (s *nativeSSHRefresh) publish(ctx context.Context, id string, validBefore uint64, private, certificate []byte, receipt publication) error {
	if !requestPattern.MatchString(id) {
		return errors.New("invalid SSH credential request ID")
	}
	previous, err := s.generationLink("current")
	if err != nil {
		return err
	}
	staged, err := s.generationLink(".next")
	if err != nil {
		return err
	}
	if staged != "" {
		if err := s.root.Remove(".next"); err != nil {
			return err
		}
	}
	generation := nativeGenerationPrefix + id
	if err := s.root.Mkdir(generation, 0700); err != nil {
		return err
	}
	switched := false
	defer func() {
		_ = s.root.Remove(".next")
		if !switched {
			_ = s.root.RemoveAll(generation)
		}
	}()
	if err := s.writeGeneration(generation, private, certificate, receipt); err != nil {
		return err
	}
	if err := s.root.Symlink(generation, ".next"); err != nil {
		return err
	}
	if err := s.directory.Sync(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if validBefore <= uint64(time.Now().Unix()) {
		return errNativeCertificateExpired
	}
	if err := s.root.Rename(".next", "current"); err != nil {
		return err
	}
	switched = true
	if err := s.directory.Sync(); err != nil {
		if restoreErr := s.restoreGeneration(previous); restoreErr != nil {
			return fmt.Errorf("credential switch durability is uncertain: %w", errors.Join(err, restoreErr))
		}
		switched = false
		return errors.Join(err, s.directory.Sync())
	}
	return nil
}

func (s *nativeSSHRefresh) generationLink(name string) (string, error) {
	target, err := s.root.Readlink(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil || !isNativeGeneration(target) {
		return "", errors.New("invalid managed SSH credential link")
	}
	return target, nil
}

func (s *nativeSSHRefresh) writeGeneration(name string, private, certificate []byte, receipt publication) error {
	root, err := s.root.OpenRoot(name)
	if err != nil {
		return err
	}
	defer root.Close()
	metadata, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	for _, file := range []string{"identity", "identity.pub", "identity-cert.pub", "publication.json"} {
		data := certificate
		if file == "identity" {
			data = private
		} else if file == "publication.json" {
			data = metadata
		}
		handle, err := root.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = handle.Write(data)
		if err == nil {
			err = handle.Sync()
		}
		if err := errors.Join(err, handle.Close()); err != nil {
			return err
		}
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (s *nativeSSHRefresh) restoreGeneration(previous string) error {
	if previous == "" {
		return s.root.Remove("current")
	}
	if err := s.root.Symlink(previous, ".next"); err != nil {
		return err
	}
	return s.root.Rename(".next", "current")
}

func (s *nativeSSHRefresh) removeOldGenerations(currentID string) error {
	entries, err := fs.ReadDir(s.root.FS(), ".")
	if err != nil {
		return err
	}
	var removed error
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() && isNativeGeneration(name) && name != nativeGenerationPrefix+currentID {
			removed = errors.Join(removed, s.root.RemoveAll(name))
		}
	}
	return removed
}
