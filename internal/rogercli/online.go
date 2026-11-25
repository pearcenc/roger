package rogercli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"github.com/joshpearce/roger/internal/wire"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

type requestOptions struct {
	account, reason, out string
	timeout, duration    time.Duration
	sources              []string
	command              []string
}

func prepareRequest(ctx context.Context, c config, root string, h host, options requestOptions) (request, []byte, string, error) {
	var r request
	if _, err := wire.ParseAccount(options.account); err != nil {
		return r, nil, "", errors.New("supply a valid --account")
	}
	sources, err := canonicalSources(options.sources)
	if err != nil {
		return r, nil, "", errors.New("supply canonical --source CIDRs")
	}
	if !accountPermitted(h.Accounts, options.account) {
		return r, nil, "", errors.New("account excluded by discovery")
	}
	client, err := newBrokerClient(c)
	if err != nil {
		return r, nil, "", err
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return r, nil, "", err
	}
	private, pub, err := keyPEM()
	if err != nil {
		return r, nil, "", err
	}
	now := uint64(time.Now().Unix())
	r = request{
		V: 1, RequestID: hex.EncodeToString(id[:]), RequesterID: c.RequesterID,
		CreatedAt: now, ExpiresAt: now + uint64(options.timeout/time.Second), Reason: options.reason,
		PublicKey: string(ssh.MarshalAuthorizedKey(pub)), HostID: h.ID, Account: options.account,
		SourceAddresses: sources, DurationSeconds: uint32(options.duration / time.Second),
	}
	intent, err := intents.Certificate(r, c.BrokerURL)
	if err != nil {
		return r, nil, "", err
	}
	signature, err := client.signer.Sign(rand.Reader, intent.Message())
	if err != nil {
		return r, nil, "", err
	}
	r.IntentSignature = signature.Blob
	body, err := json.Marshal(r)
	if err != nil {
		return r, nil, "", err
	}
	directory := filepath.Join(root, r.RequestID)
	if err = os.Mkdir(directory, 0700); err != nil {
		return r, nil, "", err
	}
	success := false
	defer func() {
		if !success {
			_ = os.RemoveAll(directory)
		}
	}()
	if err = atomicWrite(filepath.Join(directory, "identity"), private); err != nil {
		return r, nil, "", err
	}
	if err = ctx.Err(); err != nil {
		return r, nil, "", err
	}
	success = true
	return r, body, directory, nil
}
func accountPermitted(accounts *[]string, account string) bool {
	if accounts == nil {
		return true
	}
	for _, a := range *accounts {
		if a == account {
			return true
		}
	}
	return false
}
func requestCommand(command string, o *requestOptions) *cobra.Command {
	c := &cobra.Command{Use: command + " HOST", Short: "Request phone-approved SSH access", ValidArgsFunction: cobra.NoFileCompletions}
	flags := c.Flags()
	flags.StringVar(&o.account, "account", "", "SSH login user")
	flags.StringVar(&o.reason, "reason", "", "requester-supplied reason")
	flags.DurationVar(&o.timeout, "timeout", 300*time.Second, "request lifetime")
	flags.DurationVar(&o.duration, "duration", wire.DefaultCertificateDurationSeconds*time.Second, "SSH certificate login window (5m to 6h, whole seconds)")
	flags.StringArrayVar(&o.sources, "source", nil, "canonical IPv4 source CIDR (repeatable)")
	if command == "cert" {
		flags.StringVar(&o.out, "out", "", "retained certificate/key directory")
		_ = c.MarkFlagRequired("out")
		c.Example = "roger cert storage-01 --account agent-ops --source 192.0.2.1/32 --out ./certificate"
	} else {
		c.Use += " [-- COMMAND...]"
		c.Example = "roger ssh storage-01 --account agent-ops --source 192.0.2.1/32 -- id -un"
	}
	c.Args = func(cmd *cobra.Command, args []string) error {
		before := cmd.ArgsLenAtDash()
		if before < 0 {
			before = len(args)
		}
		if before != 1 || !idPattern.MatchString(args[0]) {
			return errors.New("supply one HOST; use roger hosts to list hosts; place COMMAND after --")
		}
		if command == "cert" && (len(args) != 1 || o.out == "") {
			return errors.New("cert requires --out DIR and no command")
		}
		if !validRequestText(o.reason) {
			return errors.New("--reason must be valid text of at most 256 bytes without control characters")
		}
		o.command = append([]string(nil), args[1:]...)
		if o.timeout < 30*time.Second || o.timeout > 300*time.Second || o.timeout%time.Second != 0 {
			return errors.New("timeout must be 30 to 300 whole seconds")
		}
		if o.duration < wire.MinCertificateDurationSeconds*time.Second || o.duration > wire.MaxCertificateDurationSeconds*time.Second || o.duration%time.Second != 0 {
			return errors.New("--duration must be 5 minutes to 6 hours in whole seconds")
		}
		if o.account != "" {
			if _, err := wire.ParseAccount(o.account); err != nil {
				return errors.New("supply a valid --account")
			}
		}
		if len(o.sources) > 0 {
			if _, err := canonicalSources(o.sources); err != nil {
				return errors.New("supply canonical --source CIDRs")
			}
		}
		return nil
	}
	return c
}

func online(ctx context.Context, c config, root string, args []string, out, stderr io.Writer) int {
	fail := func(code int, err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return code }
	client, err := newBrokerClient(c)
	if err != nil {
		return fail(1, err)
	}
	return onlineWithClient(ctx, c, root, args, out, stderr, client)
}

func onlineWithClient(ctx context.Context, c config, root string, args []string, out, stderr io.Writer, client *brokerClient) int {
	fail := func(code int, err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return code }
	var err error
	if args[0] == "hosts" {
		if len(args) != 1 {
			return fail(1, errors.New("hosts takes no arguments"))
		}
		var hosts api.Hosts
		if err = client.call(ctx, http.MethodGet, "/v1/hosts", nil, &hosts); err != nil {
			return fail(5, err)
		}
		for _, h := range hosts.Hosts {
			accounts := "any valid account"
			if h.Accounts != nil {
				accounts = strings.Join(*h.Accounts, ",")
			}
			if _, err = fmt.Fprintf(out, "%s\t%s\t%s\n", h.ID, h.Name, accounts); err != nil {
				return fail(1, err)
			}
		}
		return 0
	}
	var options requestOptions
	cmd := requestCommand(args[0], &options)
	cmd.RunE = func(_ *cobra.Command, _ []string) error { return nil }
	cmd.SetArgs(args[1:])
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.ExecuteContext(ctx); err != nil {
		return fail(1, err)
	}
	hostID := cmd.Flags().Arg(0)
	return onlineRequest(ctx, c, root, args[0], hostID, options, out, stderr, client)
}

func onlineRequest(ctx context.Context, c config, root, command, hostID string, options requestOptions, out, stderr io.Writer, client *brokerClient) int {
	fail := func(code int, err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return code }
	var err error
	if command == "ssh" {
		known, err := os.Stat(c.KnownHostsFile)
		if err != nil || !known.Mode().IsRegular() || known.Mode().Perm()&0022 != 0 {
			return fail(1, errors.New("knownHostsFile is missing or writable by group/other"))
		}
	}
	if len(options.sources) == 0 {
		options.sources = c.SourceAddresses[hostID]
	}
	if _, err = canonicalSources(options.sources); err != nil {
		return fail(1, errors.New("supply --source CIDRs or sourceAddresses configuration"))
	}
	var catalog api.Hosts
	if err = client.call(ctx, http.MethodGet, "/v1/hosts", nil, &catalog); err != nil {
		return fail(5, err)
	}
	var selected *host
	for _, h := range catalog.Hosts {
		if h.ID == hostID && h.Kind == "ssh" {
			copy := h
			selected = &copy
			break
		}
	}
	if selected == nil {
		return fail(1, errors.New("SSH host absent from discovery"))
	}
	if options.account == "" && selected.Accounts != nil && len(*selected.Accounts) == 1 {
		options.account = (*selected.Accounts)[0]
	}
	r, body, directory, err := prepareRequest(ctx, c, root, *selected, options)
	if err != nil {
		return fail(1, err)
	}
	if _, err = fmt.Fprintln(stderr, "Request:", r.RequestID); err != nil {
		_ = os.RemoveAll(directory)
		return fail(1, err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(directory)
		}
	}()
	requestContext, cancel := context.WithDeadline(ctx, time.Unix(int64(r.ExpiresAt), 0))
	defer cancel()
	state, code, err := waitForDecision(requestContext, client, r, body)
	if err != nil {
		return fail(code, err)
	}
	switch state.State {
	case "denied":
		_, _ = fmt.Fprintln(stderr, "roger: denied:", state.DenialCode)
		if state.DenialReason != nil {
			safe := strings.Map(func(r rune) rune {
				if unicode.IsControl(r) && r != '\n' && r != '\t' {
					return '\ufffd'
				}
				return r
			}, *state.DenialReason)
			_, _ = fmt.Fprintln(stderr, "Text from the approver:\n"+safe)
		}
		return 2
	case "expired":
		return fail(3, errors.New("request expired"))
	case "issued":
	default:
		return fail(5, errors.New("unexpected broker state"))
	}
	keyFile := filepath.Join(directory, "identity")
	private, err := readFile(keyFile, true)
	if err != nil {
		return fail(1, err)
	}
	signer, err := ssh.ParsePrivateKey(private)
	if err != nil {
		return fail(1, err)
	}
	cert, err := checkCertificate([]byte(state.Certificate), r, signer.PublicKey(), uint64(time.Now().Unix()))
	if err != nil {
		return fail(4, err)
	}
	certificate := ssh.MarshalAuthorizedKey(cert)
	// Associate the certificate directly with the private identity. A raw leaf
	// public key is filtered out by certificate-only PubkeyAcceptedAlgorithms
	// before OpenSSH associates separately configured certificates with it.
	for _, path := range []string{keyFile + "-cert.pub", keyFile + ".pub"} {
		if err = atomicWrite(path, certificate); err != nil {
			return fail(1, err)
		}
	}
	if command == "cert" {
		target, err := expand(options.out)
		if err != nil {
			return fail(1, err)
		}
		if _, err = os.Lstat(target); !os.IsNotExist(err) {
			return fail(1, errors.New("--out directory must not already exist"))
		}
		if err = os.Rename(directory, target); err != nil {
			return fail(1, err)
		}
		keep = true
		_, err = fmt.Fprintln(out, target)
		if err != nil {
			return fail(1, err)
		}
		return 0
	}
	known, err := os.Stat(c.KnownHostsFile)
	if err != nil || !known.Mode().IsRegular() || known.Mode().Perm()&0022 != 0 {
		return fail(1, errors.New("knownHostsFile is missing or writable by group/other"))
	}
	process := exec.CommandContext(ctx, "/usr/bin/ssh", sshArgs(*selected, r, keyFile, c.KnownHostsFile, options.command)...)
	process.Env = os.Environ()
	process.Stdin = os.Stdin
	process.Stdout = out
	process.Stderr = stderr
	process.WaitDelay = 5 * time.Second
	if err = process.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		return fail(1, err)
	}
	return 0
}
func waitForDecision(ctx context.Context, client *brokerClient, r request, body []byte) (api.State, int, error) {
	var state api.State
	created := false
	backoff := 200 * time.Millisecond
	for {
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return state, 3, errors.New("request expired")
			}
			return state, 1, ctx.Err()
		}
		var err error
		if !created {
			err = client.call(ctx, http.MethodPost, "/v1/requests", body, &state)
			if err == nil {
				created = true
			}
		} else {
			err = client.call(ctx, http.MethodGet, "/v1/requests/"+r.RequestID+"?wait=30", nil, &state)
		}
		if err == nil {
			if state.RequestID != r.RequestID || state.V != 1 {
				return state, 5, errors.New("mismatched broker response")
			}
			if state.State != "pending" {
				return state, 0, nil
			}
			backoff = 200 * time.Millisecond
			continue
		}
		var remote *brokerError
		if errors.As(err, &remote) {
			if remote.status == 400 || remote.status == 401 || remote.status == 403 || remote.status == 409 {
				return state, 5, err
			}
			if remote.status == 404 {
				created = false
			}
		}
		if !errors.As(err, &remote) || remote.status != 404 {
			created = true
		} // Recover a lost create response by querying the same ID.
		var entropy [1]byte
		if _, randomErr := rand.Read(entropy[:]); randomErr != nil {
			return state, 1, randomErr
		}
		delay := backoff + time.Duration(entropy[0])*time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
		if backoff < 3*time.Second {
			backoff *= 2
		}
	}
}
