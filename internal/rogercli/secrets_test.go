package rogercli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/sealed"
)

const canary = "ROGER-CANARY-123456789"

func TestSecretApprovalRequesterFlow(t *testing.T) {
	for _, mode := range []string{"vaults", "list-default", "exec-default", "list", "exec", "denied", "wrong-name", "wrong-id", "extra", "null", "corrupt", "wrong-context", "ambiguous", "nul"} {
		t.Run(mode, func(t *testing.T) {
			path, c := testConfig(t)
			var discard bytes.Buffer
			if err := identity(c, &discard); err != nil {
				t.Fatal(err)
			}
			var r api.SecretRequest
			creates := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method == "POST" {
					body, _ := io.ReadAll(req.Body)
					if api.DecodeV1(body, &r) != nil {
						t.Error("bad request")
						w.WriteHeader(400)
						return
					}
					creates++
				}
				state := api.State{V: 1, RequestID: r.RequestID, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, State: "released"}
				if mode == "denied" {
					state.State = "denied"
					state.DenialCode = "user_denied"
				} else {
					plaintext := []byte(`{"v":1,"items":[{"id":"item","name":"Canary","category":"APICredential"}]}`)
					if mode == "vaults" {
						plaintext = []byte(`{"v":1,"vaults":["infra"]}`)
					} else if mode != "list" && mode != "list-default" {
						id, name, value := "item", "Canary", canary
						if mode == "wrong-name" {
							name = "Different"
						}
						if mode == "wrong-id" {
							id = "different"
						}
						if mode == "nul" {
							value = "a\x00b"
						}
						item := secretItem{V: 1, Item: secretOverview{ID: id, Name: name, Category: "APICredential"}, Fields: []secretField{{ID: "credential", Label: "Token", Type: "Concealed", Value: value}}}
						if mode == "ambiguous" {
							item.Fields = append(item.Fields, secretField{ID: "other", Label: "Token", Type: "Concealed", Value: canary})
						}
						plaintext, _ = json.Marshal(item)
						if mode == "extra" {
							plaintext = bytes.Replace(plaintext, []byte(`"v":1`), []byte(`"v":1,"unexpected":"value"`), 1)
						}
						if mode == "null" {
							plaintext = bytes.Replace(plaintext, []byte(`"notes":""`), []byte(`"notes":null`), 1)
						}
					}
					fields := secretFields(r, c.BrokerURL)
					if mode == "wrong-context" {
						name := "other"
						fields.ItemName = &name
					}
					ciphertext, err := sealed.Seal(plaintext, fields)
					if err != nil {
						t.Error(err)
					}
					if mode == "corrupt" {
						ciphertext[35] ^= 1
					}
					state.SealedResult = base64.StdEncoding.EncodeToString(ciphertext)
				}
				_ = json.NewEncoder(w).Encode(state)
			}))
			defer server.Close()
			c.BrokerURL = server.URL
			client, err := newBrokerClient(c)
			if err != nil {
				t.Fatal(err)
			}
			client.client = server.Client()
			root := runtimeDir(path)
			if err = privateDir(root); err != nil {
				t.Fatal(err)
			}
			args := []string{"exec", "item", "--name", "Canary", "--env", "TOKEN=credential", "--file", "TOKEN_FILE=credential", "--", "/bin/sh", "-c", `test "$TOKEN" = "$(cat "$TOKEN_FILE")" || exit 10; printf '%s' "$TOKEN"; printf '%s' "$TOKEN" >&2`}
			if mode == "list" {
				args = []string{"list", "--vault", "vault"}
			}
			if mode == "ambiguous" {
				args[5] = "TOKEN=Token"
			}
			switch mode {
			case "vaults":
				args = []string{"vaults"}
			case "list-default":
				args = []string{"list"}
			case "exec-default", "list":
			default:
				args = append([]string{"exec", "--vault", "vault"}, args[1:]...)
			}
			var out, stderr bytes.Buffer
			code := secretsWithClient(t.Context(), c, root, args, &out, &stderr, client)
			expected := 4
			if mode == "list" || mode == "exec" || mode == "vaults" || strings.HasSuffix(mode, "-default") {
				expected = 0
			}
			if mode == "denied" {
				expected = 2
			}
			if code != expected {
				t.Fatalf("code=%d expected=%d, diagnostics=%s", code, expected, stderr.String())
			}
			if mode == "vaults" && (r.HostID != "@vaults" || r.Operation != "vault-directory" || out.String() != `{"v":1,"vaults":["infra"]}`) {
				t.Fatal("wrong vault directory request or output")
			}
			if strings.HasSuffix(mode, "-default") && r.HostID != "@only" {
				t.Fatal("wrong implicit vault selector")
			}
			if creates != 1 {
				t.Fatal("unexpected create count")
			}
			if strings.Contains(out.String()+stderr.String(), canary) {
				t.Fatal("secret escaped redaction")
			}
			if mode == "exec" && out.String() != "[roger:redacted]" {
				t.Fatal("missing redaction")
			}
			if expected != 0 && out.Len() != 0 {
				t.Fatal("failed request printed output")
			}
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 0 {
				t.Fatal("value directory not cleaned up")
			}
		})
	}
}
func TestSecretRedactorAllChunkBoundaries(t *testing.T) {
	values := [][]byte{[]byte(canary), []byte("123456789"), []byte("tiny")}
	input := "before " + canary + " after 123456789 tiny " + canary
	expected := "before [roger:redacted] after [roger:redacted] tiny [roger:redacted]"
	for chunk := 1; chunk <= len(input); chunk++ {
		var out bytes.Buffer
		r := newSecretRedactor(&out, values)
		for i := 0; i < len(input); i += chunk {
			end := min(i+chunk, len(input))
			if _, err := r.Write([]byte(input[i:end])); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.close(); err != nil {
			t.Fatal(err)
		}
		if out.String() != expected {
			t.Fatalf("chunk %d redaction failed", chunk)
		}
	}
}
func TestSecretBindingsAndUsageBeforeRequest(t *testing.T) {
	for _, args := range [][]string{{"exec", "item", "--name", "Name"}, {"exec", "item", "--name", "Name", "--env", "A=x", "--file", "A=y", "--", "true"}, {"exec", "item", "--name", "Name", "--env", "BAD-NAME=x", "--", "true"}, {"exec", "item", "--name", "Name", "--env", "A=x", "true"}, {"list", "--timeout", "1s"}, {"list", "extra"}} {
		if _, err := parseSecretOptions(args, io.Discard); err == nil {
			t.Fatal("bad usage accepted")
		}
	}
	item := secretItem{Fields: []secretField{{ID: "id", Label: "Label", Value: canary}, {ID: "other", Label: "Label", Value: "other"}}}
	if _, err := resolveBindings(item, []secretBinding{{variable: "A", field: "Label"}}); err == nil {
		t.Fatal("ambiguous field accepted")
	}
	if _, err := resolveBindings(item, []secretBinding{{variable: "A", field: "missing"}}); err == nil {
		t.Fatal("missing field accepted")
	}
	if values, err := resolveBindings(item, []secretBinding{{variable: "A", field: "id"}}); err != nil || string(values[0]) != canary {
		t.Fatal("ID precedence failed")
	}
}
func TestSecretCommandStatusCleanupAndStreamLifetimes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		command []string
		code    int
	}{{"exit", []string{"/bin/sh", "-c", "exit 17"}, 17}, {"not-found", []string{"roger-no-such-command-123"}, 127}, {"not-executable", []string{"/"}, 126}, {"signal", []string{"/bin/sh", "-c", "kill -TERM $$"}, 143}, {"background", []string{"/bin/sh", "-c", `(sleep .15; printf '%s' "$TOKEN") & exit 0`}, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			o := secretOptions{bindings: []secretBinding{{variable: "TOKEN", field: "id"}, {variable: "TOKEN_FILE", field: "id", file: true}}, command: tc.command}
			var out, stderr bytes.Buffer
			start := time.Now()
			code := runSecretCommand(t.Context(), root, strings.Repeat("a", 32), o, [][]byte{[]byte(canary), []byte(canary)}, &out, &stderr)
			if code != tc.code {
				t.Fatalf("code %d expected %d", code, tc.code)
			}
			if tc.name == "background" {
				if time.Since(start) < 140*time.Millisecond || out.String() != "[roger:redacted]" {
					t.Fatal("did not wait for inherited pipe EOF")
				}
			}
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 0 {
				t.Fatal("cleanup failed")
			}
		})
	}
}
func TestSecretCommandContextKillsWholeGroup(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	marker := filepath.Join(root, "ready")
	o := secretOptions{bindings: []secretBinding{{variable: "TOKEN", field: "id"}}, command: []string{"/bin/sh", "-c", fmt.Sprintf("touch '%s'; sleep 90 & wait", marker)}}
	go func() {
		for i := 0; i < 200; i++ {
			if _, err := os.Stat(marker); err == nil {
				cancel()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
	}()
	var out, stderr bytes.Buffer
	start := time.Now()
	code := runSecretCommand(ctx, root, strings.Repeat("a", 32), o, [][]byte{[]byte(canary)}, &out, &stderr)
	if code != 143 || time.Since(start) > 12*time.Second {
		t.Fatalf("group termination failed code=%d", code)
	}
	if _, err := os.Stat(filepath.Join(root, strings.Repeat("a", 32))); !os.IsNotExist(err) {
		t.Fatal("values retained")
	}
}

// Spawn a real requester-like process so signal handling and terminal group
// ownership are exercised without sending a signal to the Go test runner.
func TestSecretProcessHelper(t *testing.T) {
	mode := os.Getenv("ROGER_SECRET_PROCESS_HELPER")
	if mode == "" {
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	command := []string{"/bin/sh", "-c", `read line; test "$line" = hello || exit 19; printf '%s\n' "$TOKEN"`}
	if mode == "signals" {
		command = []string{"/bin/sh", "-c", `trap '' INT TERM HUP; echo ready; sleep 90 & wait`}
	}
	root := os.Getenv("ROGER_SECRET_TEST_ROOT")
	o := secretOptions{bindings: []secretBinding{{variable: "TOKEN", field: "credential"}}, command: command}
	code := runSecretCommand(ctx, root, strings.Repeat("d", 32), o, [][]byte{[]byte(canary)}, os.Stdout, os.Stderr)
	if mode == "terminal" {
		foreground, err := unix.IoctlGetInt(int(os.Stdin.Fd()), unix.TIOCGPGRP)
		if err != nil || foreground != syscall.Getpgrp() {
			os.Exit(18)
		}
	}
	os.Exit(code)
}
func TestSecretCommandTerminalForegroundAndRestore(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := `import os, pty, select, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.environ['ROGER_SECRET_PROCESS_HELPER'] = 'terminal'
    os.execv(sys.argv[1], [sys.argv[1], '-test.run=^TestSecretProcessHelper$'])
os.write(fd, b'hello\n')
data = b''
end = time.monotonic() + 8
while time.monotonic() < end:
    ready, _, _ = select.select([fd], [], [], .1)
    if ready:
        try: chunk = os.read(fd, 8192)
        except OSError: break
        if not chunk: break
        data += chunk
else:
    os.kill(pid, 9)
    raise SystemExit('terminal handoff timed out')
_, status = os.waitpid(pid, 0)
assert os.waitstatus_to_exitcode(status) == 0, 'terminal child failed'
assert b'[roger:redacted]' in data, 'terminal command did not read stdin and redact output'
assert b'ROGER-CANARY-' not in data, 'secret escaped'
`
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-c", script, executable)
	cmd.Env = append(os.Environ(), "ROGER_SECRET_TEST_ROOT="+t.TempDir())
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("terminal test: %v: %s", err, output)
	}
}
func TestSecretCommandSecondSignalKillsAndCleans(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	cmd := exec.Command(executable, "-test.run=^TestSecretProcessHelper$")
	cmd.Env = append(os.Environ(), "ROGER_SECRET_PROCESS_HELPER=signals", "ROGER_SECRET_TEST_ROOT="+root)
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	ready := make(chan bool, 1)
	go func() {
		line, err := bufio.NewReader(output).ReadString('\n')
		ready <- err == nil && line == "ready\n"
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("child failed before ready")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child not ready")
	}
	if err = cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if err = cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 137 {
			t.Fatalf("expected group SIGKILL, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("second signal did not kill group")
	}
	if _, err = os.Stat(filepath.Join(root, strings.Repeat("d", 32))); !os.IsNotExist(err) {
		t.Fatal("values retained after signals")
	}
}

func TestSecretRedactorDoesNotDelaySafePrompt(t *testing.T) {
	var out bytes.Buffer
	r := newSecretRedactor(&out, [][]byte{[]byte(canary)})
	if _, err := r.Write([]byte("ready\n")); err != nil || out.String() != "ready\n" {
		t.Fatal("safe prompt was buffered")
	}
}

func TestVaultDirectoryPlaintext(t *testing.T) {
	for _, valid := range []string{`{"v":1,"vaults":[]}`, `{"v":1,"vaults":["a","b"]}`} {
		if err := validateVaultDirectory([]byte(valid)); err != nil {
			t.Fatal(err)
		}
	}
	for _, invalid := range []string{`{"v":1,"vaults":null}`, `{"v":1,"vaults":["b","a"]}`, `{"v":1,"vaults":["a","a"]}`, `{"v":1,"vaults":["@only"]}`, `{"v":1,"vaults":[],"items":[]}`} {
		if validateVaultDirectory([]byte(invalid)) == nil {
			t.Error("accepted malformed directory", invalid)
		}
	}
}
