package rogercli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Each stream has its own bounded tail. Match longest first at each byte so
// overlapping bindings and arbitrary pipe chunk boundaries cannot leak a suffix.
type secretRedactor struct {
	out    io.Writer
	values [][]byte
	tail   []byte
}

func newSecretRedactor(out io.Writer, values [][]byte) *secretRedactor {
	r := &secretRedactor{out: out}
	for _, v := range values {
		if len(v) >= 8 {
			r.values = append(r.values, v)
		}
	}
	sort.Slice(r.values, func(i, j int) bool { return len(r.values[i]) > len(r.values[j]) })
	return r
}
func (r *secretRedactor) Write(p []byte) (int, error) {
	r.tail = append(r.tail, p...)
	return len(p), r.drain(false)
}
func (r *secretRedactor) close() error { return r.drain(true) }
func (r *secretRedactor) drain(final bool) error {
	n := 0
	var output []byte
	for n < len(r.tail) {
		match := 0
		incomplete := false
		for _, value := range r.values {
			if bytes.HasPrefix(r.tail[n:], value) && len(value) > match {
				match = len(value)
			}
			if len(r.tail)-n < len(value) && bytes.HasPrefix(value, r.tail[n:]) {
				incomplete = true
			}
		}
		// Buffer only a possible secret prefix; ordinary prompts must reach
		// interactive commands immediately, even before a pipe closes.
		if incomplete && !final {
			break
		}
		if match > 0 {
			output = append(output, "[roger:redacted]"...)
			n += match
		} else {
			output = append(output, r.tail[n])
			n++
		}
	}
	copy(r.tail, r.tail[n:])
	clear(r.tail[len(r.tail)-n:])
	r.tail = r.tail[:len(r.tail)-n]
	if len(output) > 0 {
		written, err := r.out.Write(output)
		if err != nil {
			return err
		}
		if written != len(output) {
			return io.ErrShortWrite
		}
	}
	return nil
}

type synchronizedOutput struct {
	mu  *sync.Mutex
	out io.Writer
}

func (w synchronizedOutput) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.out.Write(p)
}

func runSecretCommand(ctx context.Context, root, id string, o secretOptions, values [][]byte, out, stderr io.Writer) (code int) {
	if ctx.Err() != nil {
		return 1
	}
	directory := filepath.Join(root, id)
	if err := os.Mkdir(directory, 0700); err != nil {
		_, _ = fmt.Fprintln(stderr, "roger: could not create private value directory")
		return 1
	}
	defer func() {
		if err := os.RemoveAll(directory); err != nil {
			_, _ = fmt.Fprintln(stderr, "roger: private value cleanup failed")
			code = 1
		}
	}()
	env := os.Environ()
	bound := map[string]bool{}
	for _, b := range o.bindings {
		bound[b.variable] = true
	}
	filtered := env[:0]
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		if !bound[name] {
			filtered = append(filtered, e)
		}
	}
	env = filtered
	for i, b := range o.bindings {
		if len(values[i]) < 8 {
			if _, err := fmt.Fprintf(stderr, "roger: binding %s is shorter than 8 bytes; its output cannot be redacted\n", b.variable); err != nil {
				return 1
			}
		}
		value := string(values[i])
		if b.file {
			file := filepath.Join(directory, b.variable)
			if err := exclusiveWrite(file, values[i]); err != nil {
				_, _ = fmt.Fprintln(stderr, "roger: could not write private value file")
				return 1
			}
			value = file
		}
		env = append(env, b.variable+"="+value)
	}
	defer func() {
		for i := range env {
			env[i] = ""
		}
	}()
	process := exec.Command(o.command[0], o.command[1:]...)
	process.Env = env
	process.Stdin = os.Stdin
	process.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Let the child read an interactive terminal in its own foreground group.
	// Foreground uses the parent's descriptor number, as required by Go's exec.
	foreground, terminalErr := unix.IoctlGetInt(int(os.Stdin.Fd()), unix.TIOCGPGRP)
	terminal := terminalErr == nil && foreground == syscall.Getpgrp()
	if terminal {
		process.SysProcAttr.Foreground = true
		process.SysProcAttr.Ctty = int(os.Stdin.Fd())
		ignored := signal.Ignored(syscall.SIGTTOU)
		signal.Ignore(syscall.SIGTTOU)
		defer func() {
			_ = unix.IoctlSetPointerInt(int(os.Stdin.Fd()), unix.TIOCSPGRP, foreground)
			if !ignored {
				signal.Reset(syscall.SIGTTOU)
			}
		}()
	}
	stdoutRead, stdoutWrite, err := os.Pipe()
	if err != nil {
		return 1
	}
	defer stdoutRead.Close()
	defer stdoutWrite.Close()
	stderrRead, stderrWrite, err := os.Pipe()
	if err != nil {
		return 1
	}
	defer stderrRead.Close()
	defer stderrWrite.Close()
	process.Stdout = stdoutWrite
	process.Stderr = stderrWrite
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	if ctx.Err() != nil {
		return 1
	}
	if err = process.Start(); err != nil {
		_, _ = fmt.Fprintln(stderr, "roger: command could not be executed")
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return 127
		}
		return 126
	}
	_ = stdoutWrite.Close()
	_ = stderrWrite.Close()
	var mu sync.Mutex
	streams := make(chan error, 2)
	relay := func(reader *os.File, writer io.Writer) {
		r := newSecretRedactor(synchronizedOutput{&mu, writer}, values)
		_, err := io.Copy(r, reader)
		if err == nil {
			err = r.close()
		}
		clear(r.tail)
		streams <- err
	}
	go relay(stdoutRead, out)
	go relay(stderrRead, stderr)
	done := make(chan error, 1)
	go func() { done <- process.Wait() }()
	var waitErr error
	exited := false
	remaining := 2
	failedOutput := false
	var escalation *time.Timer
	var deadline <-chan time.Time
	ctxDone := ctx.Done()
	kill := func(s syscall.Signal) { _ = syscall.Kill(-process.Process.Pid, s) }
	forward := func(s syscall.Signal) {
		if escalation != nil {
			kill(syscall.SIGKILL)
			return
		}
		kill(s)
		escalation = time.NewTimer(10 * time.Second)
		deadline = escalation.C
	}
	defer func() {
		if escalation != nil {
			escalation.Stop()
		}
	}()
	for !exited || remaining > 0 {
		select {
		case s := <-signals:
			forward(s.(syscall.Signal))
			ctxDone = nil
		case <-ctxDone:
			ctxDone = nil
			select {
			case s := <-signals:
				forward(s.(syscall.Signal))
			default:
				forward(syscall.SIGTERM)
			}
		case <-deadline:
			kill(syscall.SIGKILL)
			deadline = nil
		case e := <-streams:
			remaining--
			if e != nil {
				failedOutput = true
				kill(syscall.SIGKILL)
				_ = stdoutRead.Close()
				_ = stderrRead.Close()
			}
		case waitErr = <-done:
			exited = true
			done = nil
		}
	}
	if failedOutput {
		return 1
	}
	if waitErr == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(waitErr, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal())
		}
		return exit.ExitCode()
	}
	return 126
}
