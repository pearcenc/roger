package rogercli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/cli"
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

// Run executes the authenticated requester CLI.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return cli.Execute(ctx, newCommand(stdout, stderr), args)
}
