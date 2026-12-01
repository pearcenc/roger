package pamroger

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/joshpearce/roger/internal/intents"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

func childEnvironment() []string { return []string{"PATH=/usr/bin:/bin", "HOME=/var/empty", "LANG=C"} }

func userIDs(name string) (uid, gid uint32, err error) {
	account, err := user.Lookup(name)
	if err != nil {
		return 0, 0, errConfig
	}
	u, uidErr := strconv.ParseUint(account.Uid, 10, 32)
	g, gidErr := strconv.ParseUint(account.Gid, 10, 32)
	if uidErr != nil || gidErr != nil || u == 0 {
		return 0, 0, errConfig
	}
	return uint32(u), uint32(g), nil
}

// Run dispatches entry points of the helper at its absolute package path.
// The root proof entry point accepts no arguments.
func Run(ctx context.Context, executable string, args []string) error {
	if !validHelperPath(executable) {
		return failureAt("dispatch.helper_path")
	}
	c, err := load()
	if err != nil {
		return failureAt("dispatch.config")
	}
	switch {
	case len(args) == 0:
		return returnProof(ctx, c)
	case len(args) == 1 && args[0] == "callback":
		return callback(ctx, c, executable)
	case len(args) == 1 && args[0] == "request":
		return requestApproval(ctx, c)
	case len(args) == 4 && args[0] == "supervise":
		return supervise(ctx, c, executable, args[1], args[2], args[3])
	default:
		return failureAt("dispatch.arguments")
	}
}

func validateIdentities(c config, subject, invoker string) (uint32, uint32, error) {
	if len(subject) > 64 || len(invoker) > 64 || subject == "" || invoker == "" {
		return 0, 0, errAuthentication
	}
	agent, _, agentErr := userIDs(c.Agent)
	subjectUID, _, subjectErr := userIDs(subject)
	invokerUID, _, invokerErr := userIDs(invoker)
	worker, group, workerErr := userIDs(c.RequesterUser)
	callback, _, callbackErr := userIDs(c.CallbackAccount)
	if agentErr != nil || subjectErr != nil || invokerErr != nil || workerErr != nil || callbackErr != nil ||
		subjectUID != agent || invokerUID != agent || worker == agent || callback == agent || worker == callback {
		return 0, 0, errAuthentication
	}
	return worker, group, nil
}

func supervise(ctx context.Context, c config, executable, subject, invoker, terminal string) error {
	var dir unix.Stat_t
	if os.Geteuid() != 0 || protectedDir(sockets) != nil || unix.Lstat(sockets, &dir) != nil || dir.Mode&0077 != 0 {
		return failureAt("supervisor.runtime")
	}
	uid, gid, err := validateIdentities(c, subject, invoker)
	if err != nil {
		return failureAt("supervisor.identities")
	}
	if len(terminal) > 96 {
		return failureAt("supervisor.terminal")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return failureAt("supervisor.random")
	}
	created := time.Now()
	ctx, cancel := context.WithDeadline(ctx, created.Add(time.Duration(c.TimeoutSeconds)*time.Second-time.Duration(created.Nanosecond())))
	defer cancel()
	a := attempt{
		ID: hex.EncodeToString(id[:]), Terminal: terminal,
		CreatedAt: uint64(created.Unix()), ExpiresAt: uint64(created.Unix()) + uint64(c.TimeoutSeconds),
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath(a.ID), Net: "unix"})
	if err != nil {
		return failureAt("supervisor.listen")
	}
	defer listener.Close()
	stopListener := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopListener()
	child := exec.CommandContext(ctx, executable, "request")
	child.Dir, child.Env = "/", childEnvironment()
	child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid}, Setpgid: true}
	child.WaitDelay = time.Second
	input, err := child.StdinPipe()
	if err != nil {
		return failureAt("supervisor.requester_input")
	}
	defer input.Close()
	output, err := child.StdoutPipe()
	if err != nil {
		return failureAt("supervisor.requester_output")
	}
	defer output.Close()
	if err := child.Start(); err != nil {
		return failureAt("supervisor.requester_start")
	}
	parent := os.Getppid()
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if parent <= 1 || os.Getppid() != parent {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-watched }()
	if err := json.NewEncoder(input).Encode(a); err != nil {
		cancel()
		_ = child.Wait()
		return failureAt("supervisor.request_write")
	}
	var leaf [32]byte
	if _, err := io.ReadFull(output, leaf[:]); err != nil {
		cancel()
		_ = child.Wait()
		return failureAt("supervisor.leaf_read")
	}
	_ = output.Close()
	key, err := ssh.NewPublicKey(ed25519.PublicKey(leaf[:]))
	if err != nil {
		cancel()
		_ = child.Wait()
		return failureAt("supervisor.leaf_key")
	}
	intent, err := intents.Sudo(c.requestBody(a, key), c.BrokerOrigin)
	if err != nil {
		cancel()
		_ = child.Wait()
		return failureAt("supervisor.intent")
	}
	if _, err := input.Write([]byte{ready}); err != nil {
		cancel()
		_ = child.Wait()
		return failureAt("supervisor.request_acknowledgement")
	}
	_ = input.Close()
	return finishAttempt(ctx, cancel, listener, child, a.ID, intent.KeyID()[len(intent.KeyID())-64:], leaf)
}

func finishAttempt(ctx context.Context, cancel context.CancelFunc, listener *net.UnixListener, child *exec.Cmd, id, digest string, leaf [32]byte) error {
	results := make(chan error, 2)
	go func() {
		if err := child.Wait(); err != nil {
			results <- failureAt("supervisor.requester_exit")
			return
		}
		results <- nil
	}()
	go func() { results <- acceptProof(ctx, listener, id, digest, leaf) }()
	return waitForAttempt(ctx, cancel, results)
}

// Both goroutines are joined even on failure. The context is checked after
// both results so cancellation can win against a completed proof exchange.
func waitForAttempt(ctx context.Context, cancel context.CancelFunc, results <-chan error) error {
	var failure error
	for range 2 {
		if err := <-results; err != nil && failure == nil {
			failure = err
			cancel()
		}
	}
	if failure != nil {
		return failure
	}
	if ctx.Err() != nil {
		return failureAt("supervisor.context")
	}
	return nil
}

func acceptProof(ctx context.Context, listener *net.UnixListener, id, digest string, leaf [32]byte) error {
	conn, err := listener.AcceptUnix()
	if err != nil {
		return failureAt("supervisor.proof_accept")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if !rootPeer(conn) {
		return failureAt("supervisor.proof_peer")
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return failureAt("supervisor.challenge_random")
	}
	return readProof(conn, challenge, id, digest, leaf)
}
