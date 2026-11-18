package rogercli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/version"
	"golang.org/x/crypto/ssh"
)

type request = api.CertificateRequest

func keyPEM() ([]byte, ssh.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, nil, err
	}
	key, err := ssh.NewPublicKey(pub)
	return pem.EncodeToMemory(block), key, err
}
func identity(c config, out io.Writer) error {
	if err := privateDir(filepath.Dir(c.IdentityFile)); err != nil {
		return err
	}
	data, pub, err := keyPEM()
	if err != nil {
		return err
	}
	if err = exclusiveWrite(c.IdentityFile, data); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s%s\n", ssh.MarshalAuthorizedKey(pub), ssh.FingerprintSHA256(pub))
	return err
}
func runtimeDir(configPath string) string { return filepath.Join(filepath.Dir(configPath), "runtime") }
func sweep(root string, now time.Time) error {
	if err := privateDir(root); err != nil {
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !requestPattern.MatchString(entry.Name()) || !entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if now.Sub(info.ModTime()) > time.Hour {
			if err = os.RemoveAll(filepath.Join(root, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

type sourceFlags []string

func (s *sourceFlags) String() string     { return fmt.Sprint([]string(*s)) }
func (s *sourceFlags) Set(v string) error { *s = append(*s, v); return nil }

// Run executes the authenticated requester CLI.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "--version" {
		if _, err := fmt.Fprintln(stdout, "roger "+version.String()); err != nil {
			return 1
		}
		return 0
	}
	configPath := "~/.config/roger/roger.json"
	if len(args) >= 2 && args[0] == "--config" {
		configPath = args[1]
		args = args[2:]
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		_, err := fmt.Fprintln(stdout, "roger [--config FILE] register [--broker URL --name NAME] | identity init | hosts | ssh HOST --account ACCOUNT --source CIDR --reason TEXT [-- COMMAND...] | cert HOST --out DIR | aws propose-profile (--out FILE | --submit) [PROFILE FLAGS] | aws submit-profile --file FILE | aws profile-status --id ID | aws exec --profile-file FILE --reason TEXT -- COMMAND... | secrets discover [--vault VAULT] | secrets list [--vault VAULT] | secrets exec ITEM-ID --name NAME (--env VAR=FIELD | --file VAR=FIELD)... -- COMMAND...")
		if err != nil {
			return 1
		}
		return 0
	}
	fail := func(err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return 1 }
	path, err := expand(configPath)
	if err != nil {
		return fail(err)
	}
	if len(args) > 0 && args[0] == "register" {
		return registerRequester(ctx, path, args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "aws" {
		return aws(ctx, path, args[1:], stdout, stderr)
	}
	c, err := loadConfig(path)
	if err != nil {
		return fail(err)
	}
	root := runtimeDir(path)
	if err = sweep(root, time.Now()); err != nil {
		return fail(err)
	}
	if len(args) == 2 && args[0] == "identity" && args[1] == "init" {
		if err = identity(c, stdout); err != nil {
			return fail(err)
		}
		return 0
	}
	if len(args) > 0 && args[0] == "secrets" {
		return secrets(ctx, c, root, args[1:], stdout, stderr)
	}
	if len(args) > 0 && (args[0] == "hosts" || args[0] == "ssh" || args[0] == "cert") {
		return online(ctx, c, root, args, stdout, stderr)
	}

	return fail(errors.New("unknown command; use --help"))
}
