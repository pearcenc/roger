package pamroger

import (
	"bytes"
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/joshpearce/roger/internal/sshcert"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

const maxCertificateText = 8192

type verifiedProof struct {
	id, digest string
	leaf       [32]byte
}

func (c config) verifyProof(text string, now uint64) (verifiedProof, error) {
	var result verifiedProof
	cert, err := sshcert.ParseSudoText(text)
	if err != nil {
		return result, errAuthentication
	}
	if !bytes.Equal(cert.SignatureKey.Marshal(), c.ca.Marshal()) ||
		cert.ValidPrincipals[0] != c.HostID+":sudo-auth:"+c.CallbackAccount ||
		now < cert.ValidAfter || now >= cert.ValidBefore {
		return result, errAuthentication
	}
	id, digest, _ := strings.Cut(strings.TrimPrefix(cert.KeyId, "roger:sudo-auth:"), ":")
	var leaf struct {
		Algorithm string
		Raw       []byte
	}
	if err := ssh.Unmarshal(cert.Key.Marshal(), &leaf); err != nil || len(leaf.Raw) != len(result.leaf) {
		return result, errAuthentication
	}
	result.id, result.digest = id, digest
	copy(result.leaf[:], leaf.Raw)
	return result, nil
}

func callback(ctx context.Context, c config, executable string) error {
	uid, _, err := userIDs(c.CallbackAccount)
	if err != nil || uid != uint32(os.Getuid()) || uid != uint32(os.Geteuid()) {
		return failureAt("callback.identity")
	}
	text, err := readAuthRecord(os.Getenv("SSH_USER_AUTH"), uid)
	if err != nil {
		return failureAt("callback.auth_record")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/sudo", "-n", "--", executable)
	cmd.Dir = "/"
	cmd.Env = childEnvironment()
	cmd.Stdin = strings.NewReader(text)
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return failureAt("callback.proof_exit")
	}
	return nil
}

func readAuthRecord(path string, uid uint32) (string, error) {
	if filepath.Dir(path) != "/tmp" || !strings.HasPrefix(filepath.Base(path), "sshauth.") || len(path) > 128 {
		return "", errAuthentication
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", errAuthentication
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != uid ||
		stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0077 != 0 || stat.Size > maxCertificateText {
		return "", errAuthentication
	}
	record, err := io.ReadAll(io.LimitReader(file, maxCertificateText+1))
	if err != nil {
		return "", errAuthentication
	}
	return certificateFromRecord(record)
}

func certificateFromRecord(record []byte) (string, error) {
	if len(record) > maxCertificateText || !bytes.HasSuffix(record, []byte("\n")) {
		return "", errAuthentication
	}
	line := string(record[:len(record)-1])
	text, ok := strings.CutPrefix(line, "publickey ")
	if !ok || strings.ContainsAny(text, "\r\n") {
		return "", errAuthentication
	}
	if _, err := sshcert.ParseSudoText(text); err != nil {
		return "", errAuthentication
	}
	return text, nil
}

func returnProof(ctx context.Context, c config) error {
	if os.Geteuid() != 0 {
		return failureAt("proof.privilege")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// The forced callback supplies a complete bounded file through stdin.
	// Bound an incomplete pipe independently of the root socket exchange.
	deadline, _ := ctx.Deadline()
	text, err := readProofInput(os.Stdin, deadline)
	if err != nil {
		return failureAt("proof.input")
	}
	token, err := c.verifyProof(string(text), uint64(time.Now().Unix()))
	if err != nil {
		return failureAt("proof.certificate")
	}
	if protectedDir(sockets) != nil {
		return failureAt("proof.runtime")
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socketPath(token.id))
	if err != nil {
		return failureAt("proof.connect")
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return failureAt("proof.deadline")
	}
	if !rootPeer(conn.(*net.UnixConn)) {
		return failureAt("proof.peer")
	}
	var challenge [32]byte
	if _, err := io.ReadFull(conn, challenge[:]); err != nil {
		return failureAt("proof.challenge_read")
	}
	if _, err := fmt.Fprintf(conn, "%s%s%s%s", challenge[:], token.id, token.digest, token.leaf[:]); err != nil {
		return failureAt("proof.response_write")
	}
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != ready {
		return failureAt("proof.acknowledgement")
	}
	return nil
}

func readProofInput(file *os.File, deadline time.Time) ([]byte, error) {
	fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, errAuthentication
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, errAuthentication
	}
	// An already nonblocking descriptor lets Go register pipe deadlines.
	in := os.NewFile(uintptr(fd), "proof input")
	defer in.Close()
	if err := in.SetReadDeadline(deadline); err != nil {
		return nil, errAuthentication
	}
	text, err := io.ReadAll(io.LimitReader(in, maxCertificateText+1))
	if err != nil || len(text) > maxCertificateText {
		return nil, errAuthentication
	}
	return text, nil
}

func socketPath(id string) string { return sockets + "/" + id + ".sock" }

func rootPeer(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var root bool
	err = raw.Control(func(fd uintptr) {
		credentials, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		root = err == nil && credentials.Uid == 0
	})
	return err == nil && root
}

func readProof(conn io.ReadWriter, challenge [32]byte, id, digest string, leaf [32]byte) error {
	if _, err := conn.Write(challenge[:]); err != nil {
		return failureAt("supervisor.challenge_write")
	}
	var frame [32 + 32 + 64 + 32]byte
	if _, err := io.ReadFull(conn, frame[:]); err != nil {
		return failureAt("supervisor.response_read")
	}
	if subtle.ConstantTimeCompare(frame[:32], challenge[:]) != 1 ||
		string(frame[32:64]) != id || string(frame[64:128]) != digest || !bytes.Equal(frame[128:], leaf[:]) {
		return failureAt("supervisor.response_binding")
	}
	_, err := conn.Write([]byte{ready})
	if err != nil {
		return failureAt("supervisor.acknowledgement_write")
	}
	return nil
}
