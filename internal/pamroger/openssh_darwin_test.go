package pamroger

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

// Use the stock SSH server with synthetic keys and the invoking unprivileged
// user. Exercise the fixed-action shell without changing the account's login
// shell. The synthetic helper captures only the server's public record.
func TestSudoProfileWithDisposableOpenSSH(t *testing.T) {
	if os.Getenv("ROGER_TEST_OPENSSH") != "1" {
		t.Skip("set ROGER_TEST_OPENSSH=1 to exercise the disposable SSH listener")
	}
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.ParseAccount(current.Username); err != nil || os.Geteuid() == 0 {
		t.Skip("requires a supported unprivileged test account")
	}
	dir := t.TempDir()
	hostFile := filepath.Join(dir, "host")
	recordFile := filepath.Join(dir, "record")
	shellPath := filepath.Join(dir, "roger-callback-shell")
	if err := os.WriteFile(shellPath, callbackShell, 0700); err != nil {
		t.Fatal(err)
	}
	const helper = `#!/bin/sh
[ "$#" -eq 1 ] && [ "$1" = callback ] || exit 1
exec /bin/cp "$SSH_USER_AUTH" "${0%/*}/record"
`
	if err := os.WriteFile(filepath.Join(dir, "roger-pam"), []byte(helper), 0700); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.CommandContext(t.Context(), "/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostFile).CombinedOutput(); err != nil {
		t.Fatalf("generate synthetic SSH host key: %v: %s", err, output)
	}
	hostText, err := os.ReadFile(hostFile + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	host, _, _, _, err := ssh.ParseAuthorizedKey(hostText)
	if err != nil {
		t.Fatal(err)
	}
	ca, leaf := sudoKeys(t)
	c := config{HostID: "test-host", CallbackAccount: current.Username, ca: ca.PublicKey(), host: host}
	principal := c.HostID + ":sudo-auth:" + c.CallbackAccount
	cfgPath := filepath.Join(dir, "sshd_config")
	cfg := fmt.Sprintf(`HostKey "%s"
TrustedUserCAKeys "%s"
AuthorizedPrincipalsFile "%s"
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
UsePAM no
PermitTTY no
PermitUserRC no
DisableForwarding yes
ExposeAuthInfo yes
ForceCommand '%s' -c 'exit 99'
`, hostFile, filepath.Join(dir, "ca.pub"), filepath.Join(dir, "principals"), strings.ReplaceAll(shellPath, "'", "'\\''"))
	for path, data := range map[string][]byte{
		cfgPath:                          []byte(cfg),
		filepath.Join(dir, "ca.pub"):     ssh.MarshalAuthorizedKey(ca.PublicKey()),
		filepath.Join(dir, "principals"): []byte(principal + "\n"),
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	now := uint64(time.Now().Unix())
	id := strings.Repeat("a", 32)
	cert := ssh.Certificate{
		Key: leaf.PublicKey(), Serial: 1, CertType: ssh.UserCert, KeyId: "roger:sudo-auth:" + id + ":" + strings.Repeat("b", 64),
		ValidPrincipals: []string{principal}, ValidAfter: now - 60, ValidBefore: now + 60,
		Permissions: ssh.Permissions{CriticalOptions: map[string]string{"source-address": wire.SudoSourceAddress}},
	}
	for _, test := range []struct {
		name string
		cert ssh.Certificate
		ok   bool
	}{
		{"sudo", cert, true},
		{"ordinary ssh", ssh.Certificate{
			Key: cert.Key, Serial: 2, CertType: ssh.UserCert, KeyId: "roger:" + id,
			ValidPrincipals: []string{c.HostID + ":" + c.CallbackAccount}, ValidAfter: now - 60, ValidBefore: now + 60,
			Permissions: ssh.Permissions{CriticalOptions: cert.CriticalOptions, Extensions: map[string]string{"permit-pty": ""}},
		}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			signer, err := ssh.NewCertSigner(signCertificate(t, test.cert, ca), leaf)
			if err != nil {
				t.Fatal(err)
			}
			if err := tryDisposableCallback(t.Context(), c, signer, cfgPath); (err == nil) != test.ok {
				t.Fatalf("unexpected SSH authentication outcome: %v", err)
			}
			if test.ok {
				record, err := os.ReadFile(recordFile)
				if err != nil {
					t.Fatal(err)
				}
				text, err := certificateFromRecord(record)
				if err != nil {
					t.Fatal(err)
				}
				if token, err := c.verifyProof(text, now); err != nil || token.id != id {
					t.Fatalf("SSH_USER_AUTH does not carry the signed sudo credential: %v", err)
				}
			}
		})
	}
}

func tryDisposableCallback(ctx context.Context, c config, signer ssh.Signer, cfgPath string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		return err
	}
	c.SSHPort = uint16(listener.Addr().(*net.TCPAddr).Port)
	client := make(chan error, 1)
	go func() { client <- connectCallback(ctx, c, signer) }()
	waited := false
	defer func() {
		if !waited {
			cancel()
			<-client
		}
	}()
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	socket, err := conn.File()
	_ = conn.Close()
	if err != nil {
		return err
	}
	server := exec.CommandContext(ctx, "/usr/sbin/sshd", "-i", "-e", "-f", cfgPath)
	server.Stdin, server.Stdout = socket, socket
	if err := server.Start(); err != nil {
		_ = socket.Close()
		return err
	}
	_ = socket.Close()
	err = <-client
	waited = true
	_ = server.Wait()
	return err
}
