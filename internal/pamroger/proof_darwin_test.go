package pamroger

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

func sudoKeys(t *testing.T) (ssh.Signer, ssh.Signer) {
	t.Helper()
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ssh.NewSignerFromKey(ca)
	if err != nil {
		t.Fatal(err)
	}
	_, leaf, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafSigner, err := ssh.NewSignerFromKey(leaf)
	if err != nil {
		t.Fatal(err)
	}
	return caSigner, leafSigner
}

func signCertificate(t *testing.T, c ssh.Certificate, ca ssh.Signer) *ssh.Certificate {
	t.Helper()
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return &c
}

func TestProofRequiresPinnedCAAndSudoProfile(t *testing.T) {
	t.Parallel()
	ca, leaf := sudoKeys(t)
	cfg := config{HostID: "test-host", CallbackAccount: "_roger_callback", ca: ca.PublicKey()}
	id, digest := strings.Repeat("a", 32), strings.Repeat("b", 64)
	base := ssh.Certificate{
		Key: leaf.PublicKey(), Serial: 1, CertType: ssh.UserCert, KeyId: "roger:sudo-auth:" + id + ":" + digest,
		ValidPrincipals: []string{"test-host:sudo-auth:_roger_callback"}, ValidAfter: 900, ValidBefore: 1200,
		Permissions: ssh.Permissions{CriticalOptions: map[string]string{"source-address": wire.SudoSourceAddress}},
	}
	signed := signCertificate(t, base, ca)
	encoded := ssh.MarshalAuthorizedKey(signed)
	record := append([]byte("publickey "), encoded...)
	body, err := certificateFromRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cfg.verifyProof(body, 1000)
	if err != nil || got.id != id || got.digest != digest {
		t.Fatalf("valid proof rejected: %v", err)
	}
	fabricated := append([]byte(nil), record...)
	fabricated[len(fabricated)-3] ^= 1
	for _, record := range [][]byte{fabricated, append(record, record...), []byte("password\n"), make([]byte, maxCertificateText+1)} {
		if _, err := certificateFromRecord(record); err == nil {
			t.Fatal("invalid SSH auth record accepted")
		}
	}
	otherCA, _ := sudoKeys(t)
	for _, tc := range []struct {
		name string
		now  uint64
		cert *ssh.Certificate
	}{
		{"other CA", 1000, signCertificate(t, base, otherCA)},
		{"expired", 1200, signed},
		{"not yet valid", 899, signed},
		{"different host", 1000, func() *ssh.Certificate {
			c := base
			c.ValidPrincipals = []string{"another-host:sudo-auth:_roger_callback"}
			return signCertificate(t, c, ca)
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := cfg.verifyProof(string(ssh.MarshalAuthorizedKey(tc.cert)), tc.now); err == nil {
				t.Fatal("invalid certificate accepted")
			}
		})
	}
}

func TestConcurrentProofAttemptsStayIsolated(t *testing.T) {
	t.Parallel()
	id, digest := strings.Repeat("a", 32), strings.Repeat("b", 64)
	otherID := strings.Repeat("c", 32)
	challenge := [32]byte{1}
	leaf := [32]byte{2}
	for _, tc := range []struct {
		name, expectedID string
		echo             [32]byte
		leaf             [32]byte
		ok               bool
	}{
		{"matching", id, challenge, leaf, true},
		{"other attempt", otherID, challenge, leaf, false},
		{"old challenge", id, [32]byte{3}, leaf, false},
		{"other leaf", id, challenge, [32]byte{4}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root, peer := net.Pipe()
			t.Cleanup(func() { _ = root.Close(); _ = peer.Close() })
			deadline := time.Now().Add(2 * time.Second)
			if err := root.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				defer root.Close()
				result <- readProof(root, challenge, tc.expectedID, digest, leaf)
			}()
			var got [32]byte
			if _, err := io.ReadFull(peer, got[:]); err != nil || got != challenge {
				t.Fatalf("challenge exchange failed: %v", err)
			}
			frame := bytes.Join([][]byte{tc.echo[:], []byte(id), []byte(digest), tc.leaf[:]}, nil)
			if _, err := peer.Write(frame); err != nil {
				t.Fatal(err)
			}
			var ack [1]byte
			_, readErr := io.ReadFull(peer, ack[:])
			if err := <-result; (err == nil) != tc.ok || (readErr == nil && ack[0] == ready) != tc.ok {
				t.Fatalf("proof or acknowledgment mismatch: %v, %v", err, readErr)
			}
		})
	}
}

func TestProofInputHasDeadlineAndBound(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		body   []byte
		closed bool
		ok     bool
	}{
		{"complete", []byte("body"), true, true},
		{"oversize", make([]byte, maxCertificateText+1), true, false},
		{"incomplete", []byte("body"), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			defer writer.Close()
			done := make(chan error, 1)
			go func() {
				_, err := writer.Write(tc.body)
				if tc.closed {
					err = writer.Close()
				}
				done <- err
			}()
			data, err := readProofInput(reader, time.Now().Add(time.Second))
			_ = reader.Close()
			<-done
			if (err == nil) != tc.ok || (tc.ok && !bytes.Equal(data, tc.body)) {
				t.Fatalf("unexpected pipe read: %v", err)
			}
		})
	}
}

func TestProofSocketUsesKernelPeerIdentity(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("/tmp", "roger-proof-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(dir)
	path := filepath.Join(dir, "test.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	dialer := net.Dialer{}
	client, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	peer, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if got := rootPeer(peer); got != (os.Geteuid() == 0) {
		t.Fatalf("root peer result %t does not match effective UID", got)
	}
}

func TestAttemptRequiresBothResultsBeforeCancellation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		ctx    func(context.Context) (context.Context, context.CancelFunc)
		first  error
		second error
		ok     bool
	}{
		{"both succeed", context.WithCancel, nil, nil, true},
		{"proof fails", context.WithCancel, errAuthentication, nil, false},
		{"child fails after proof", context.WithCancel, nil, errAuthentication, false},
		{"proof races cancellation", func(parent context.Context) (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(parent)
			cancel()
			return ctx, cancel
		}, nil, nil, false},
		{"proof races deadline", func(parent context.Context) (context.Context, context.CancelFunc) {
			return context.WithDeadline(parent, time.Now().Add(-time.Second))
		}, nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := tc.ctx(t.Context())
			defer cancel()
			results := make(chan error, 2)
			results <- tc.first
			results <- tc.second
			if err := waitForAttempt(ctx, cancel, results); (err == nil) != tc.ok || len(results) != 0 {
				t.Fatalf("unexpected authentication or cleanup result: %v", err)
			}
		})
	}
}

func FuzzSudoAuthRecord(f *testing.F) {
	f.Add([]byte("publickey ssh-ed25519-cert-v01@openssh.com garbage\n"))
	f.Add([]byte("password\n"))
	f.Fuzz(func(_ *testing.T, data []byte) { _, _ = certificateFromRecord(data) })
}
