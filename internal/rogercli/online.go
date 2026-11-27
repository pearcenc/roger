package rogercli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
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
	native               *nativeSSHRefresh
}

type accessRecord struct {
	Request      api.CertificateRequest `json:"request"`
	State        string                 `json:"state"`
	ValidBefore  uint64                 `json:"validBefore,omitempty"`
	DenialCode   string                 `json:"denialCode,omitempty"`
	DenialReason *string                `json:"denialReason,omitempty"`
}

type accessBinding struct {
	BrokerURL          string `json:"brokerUrl"`
	RequesterPublicKey string `json:"requesterPublicKey"`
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
		V: 1, Operation: api.SSHOperation, RequestID: hex.EncodeToString(id[:]), RequesterID: c.RequesterID,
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
	if err = atomicWrite(filepath.Join(directory, "request.json"), body); err != nil {
		return r, nil, "", err
	}
	binding, err := json.Marshal(accessBinding{BrokerURL: c.BrokerURL, RequesterPublicKey: string(ssh.MarshalAuthorizedKey(client.signer.PublicKey()))})
	if err != nil {
		return r, nil, "", err
	}
	if err = atomicWrite(filepath.Join(directory, "binding.json"), binding); err != nil {
		return r, nil, "", err
	}
	if err = ctx.Err(); err != nil {
		return r, nil, "", err
	}
	success = true
	return r, body, directory, nil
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
	} else if command != "refresh" {
		c.Use += " [-- COMMAND...]"
		c.Example = "roger ssh storage-01 --account agent-ops --source 192.0.2.1/32 -- id -un"
	}
	c.Args = func(cmd *cobra.Command, args []string) error {
		before := cmd.ArgsLenAtDash()
		if before < 0 {
			before = len(args)
		}
		if before != 1 || !validTargetArgument(args[0]) {
			return errors.New("supply one configured [USER@]HOST; place COMMAND after --")
		}
		if command == "cert" && (len(args) != 1 || o.out == "") {
			return errors.New("cert requires --out DIR and no command")
		}
		if command == "refresh" && cmd.ArgsLenAtDash() >= 0 {
			return errors.New("refresh accepts one target and no remote command")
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

func acquireCommand(o *requestOptions) *cobra.Command {
	c := requestCommand("acquire", o)
	c.Use = "acquire HOST"
	c.Short = "Submit an SSH access request without waiting"
	c.Example = "roger acquire storage-01 --account agent-ops --source 192.0.2.1/32"
	c.Args = func(cmd *cobra.Command, args []string) error {
		if len(args) != 1 || !validTargetArgument(args[0]) {
			return errors.New("supply one configured [USER@]HOST")
		}
		if !validRequestText(o.reason) {
			return errors.New("--reason must be valid text of at most 256 bytes without control characters")
		}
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

func validTargetArgument(arg string) bool {
	account, id, hasAccount := strings.Cut(arg, "@")
	if !hasAccount {
		return idPattern.MatchString(arg)
	}
	_, err := wire.ParseAccount(account)
	return err == nil && idPattern.MatchString(id)
}

func selectSSHTarget(c config, arg string, requestedAccount string) (string, sshTarget, string, error) {
	account, id, hasAccount := strings.Cut(arg, "@")
	if !hasAccount {
		id, account = account, ""
	}
	target, ok := c.SSHTargets[id]
	if !ok {
		return "", sshTarget{}, "", errors.New("SSH target is absent from sshTargets configuration")
	}
	if err := target.validate(); err != nil {
		return "", sshTarget{}, "", err
	}
	if requestedAccount != "" {
		account = requestedAccount
	}
	if account == "" {
		account = target.Account
	}
	if account == "" {
		local, err := user.Current()
		if err != nil {
			return "", sshTarget{}, "", errors.New("cannot identify the local user; supply --account")
		}
		account = local.Username
	}
	if _, err := wire.ParseAccount(account); err != nil {
		return "", sshTarget{}, "", errors.New("supply a valid --account")
	}
	return id, target, account, nil
}

func resolveSSHTarget(ctx context.Context, c config, arg string, options *requestOptions) (string, host, error) {
	id, target, account, err := selectSSHTarget(c, arg, options.account)
	if err != nil {
		return "", host{}, err
	}
	options.account = account
	address := target.Address
	if len(options.sources) == 0 {
		options.sources = target.SourceAddresses
	}
	if len(options.sources) == 0 {
		options.sources = c.SourceAddresses[id]
	}
	if len(options.sources) == 0 && target.SourcePreserving {
		// UDP connect selects the local route without sending an application packet.
		// Use the same resolved destination for OpenSSH.
		var dialer net.Dialer
		conn, err := dialer.DialContext(ctx, "udp4", net.JoinHostPort(address, strconv.Itoa(target.Port)))
		if err != nil {
			return "", host{}, errors.New("cannot determine the direct IPv4 source; supply --source")
		}
		address = conn.RemoteAddr().(*net.UDPAddr).IP.String()
		options.sources = []string{conn.LocalAddr().(*net.UDPAddr).IP.String() + "/32"}
		if err = conn.Close(); err != nil {
			return "", host{}, errors.New("cannot finish direct IPv4 route selection; supply --source")
		}
	}
	sources, err := canonicalSources(options.sources)
	if err != nil {
		return "", host{}, errors.New("supply --source CIDRs or configure a source-preserving SSH target")
	}
	options.sources = sources
	return id, host{ID: id, Address: address, Port: target.Port}, nil
}

func currentAuthority(ctx context.Context, client *brokerClient) (string, error) {
	var result api.Authority
	if err := client.call(ctx, http.MethodGet, "/v2/authority", nil, &result); err != nil {
		return "", err
	}
	if result.V != 1 || !strings.HasPrefix(result.CAFingerprint, "SHA256:") || len(result.CAFingerprint) != 50 {
		return "", errors.New("invalid paired CA response")
	}
	return result.CAFingerprint, nil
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
	hostID, selected, err := resolveSSHTarget(ctx, c, hostID, &options)
	if err != nil {
		return fail(1, err)
	}
	ca, err := currentAuthority(ctx, client)
	if err != nil {
		return fail(5, err)
	}
	if command == "ssh" || command == "acquire" {
		if cached, ok := findCachedAccess(root, c, hostID, options, ca); ok {
			if command == "acquire" {
				body, readErr := readFile(filepath.Join(cached.directory, "state.json"), true)
				var record accessRecord
				if readErr == nil && json.Unmarshal(body, &record) == nil {
					return writeAccessJSON(out, record)
				}
			} else {
				return runSSH(ctx, c, selected, cached.request, cached.directory, options.command, out, stderr)
			}
		}
	}
	r, body, directory, err := prepareRequest(ctx, c, root, selected, options)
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
	if command == "acquire" {
		var state api.State
		if err = client.call(ctx, http.MethodPost, "/v2/requests", body, &state); err != nil {
			return fail(5, err)
		}
		if state.V != 1 || state.RequestID != r.RequestID || state.State != "pending" {
			return fail(5, errors.New("mismatched broker response"))
		}
		keep = true
		return writeAccessJSON(out, accessRecord{Request: r, State: "pending"})
	}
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
	cert, err := checkCertificate([]byte(state.Certificate), r, signer.PublicKey(), ca, uint64(time.Now().Unix()))
	if err != nil {
		return fail(4, err)
	}
	certificate := ssh.MarshalAuthorizedKey(cert)
	if options.native != nil {
		return finishNativeSSHRefresh(ctx, client, options.native, r, ca, cert.ValidBefore, private, certificate, out, stderr)
	}
	// Associate the certificate directly with the private identity. A raw leaf
	// public key is filtered out by certificate-only PubkeyAcceptedAlgorithms
	// before OpenSSH associates separately configured certificates with it.
	for _, path := range []string{keyFile + "-cert.pub", keyFile + ".pub"} {
		if err = atomicWrite(path, certificate); err != nil {
			return fail(1, err)
		}
	}
	if err = writeState(directory, accessRecord{Request: r, State: "ready", ValidBefore: cert.ValidBefore}); err != nil {
		return fail(1, err)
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
	keep = true
	return runSSH(ctx, c, selected, r, directory, options.command, out, stderr)
}

type cachedAccess struct {
	request   api.CertificateRequest
	directory string
}

func findCachedAccess(root string, c config, hostID string, options requestOptions, ca string) (cachedAccess, bool) {
	client, err := newBrokerClient(c)
	if err != nil {
		return cachedAccess{}, false
	}
	publicKey := string(ssh.MarshalAuthorizedKey(client.signer.PublicKey()))
	entries, err := os.ReadDir(root)
	if err != nil {
		return cachedAccess{}, false
	}
	sources, err := canonicalSources(options.sources)
	if err != nil {
		return cachedAccess{}, false
	}
	now := uint64(time.Now().Unix())
	for _, entry := range entries {
		if !entry.IsDir() || !requestPattern.MatchString(entry.Name()) {
			continue
		}
		var record accessRecord
		body, err := readFile(filepath.Join(root, entry.Name(), "state.json"), true)
		if err != nil || json.Unmarshal(body, &record) != nil {
			continue
		}
		r := record.Request
		var binding accessBinding
		bindingBody, bindingErr := readFile(filepath.Join(root, entry.Name(), "binding.json"), true)
		if bindingErr != nil || json.Unmarshal(bindingBody, &binding) != nil {
			continue
		}
		if record.State == "ready" && record.ValidBefore > now && binding.BrokerURL == c.BrokerURL && binding.RequesterPublicKey == publicKey && r.RequesterID == c.RequesterID && r.HostID == hostID && r.Account == options.account && r.DurationSeconds == uint32(options.duration/time.Second) && slices.Equal(r.SourceAddresses, sources) {
			directory := filepath.Join(root, entry.Name())
			private, privateErr := readFile(filepath.Join(directory, "identity"), true)
			certificate, certificateErr := readFile(filepath.Join(directory, "identity-cert.pub"), false)
			signer, signerErr := ssh.ParsePrivateKey(private)
			if privateErr != nil || certificateErr != nil || signerErr != nil {
				continue
			}
			cert, checkErr := checkCertificate(certificate, r, signer.PublicKey(), ca, now)
			if checkErr != nil || cert.ValidBefore != record.ValidBefore {
				continue
			}
			return cachedAccess{r, directory}, true
		}
	}
	return cachedAccess{}, false
}

func runSSH(ctx context.Context, c config, selected host, r api.CertificateRequest, directory string, command []string, out, stderr io.Writer) int {
	fail := func(code int, err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return code }
	known, err := os.Stat(c.KnownHostsFile)
	if err != nil || !known.Mode().IsRegular() || known.Mode().Perm()&0022 != 0 {
		return fail(1, errors.New("knownHostsFile is missing or writable by group/other"))
	}
	keyFile := filepath.Join(directory, "identity")
	process := exec.CommandContext(ctx, "/usr/bin/ssh", sshArgs(selected, r, keyFile, c.KnownHostsFile, command)...)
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

func writeState(directory string, record accessRecord) error {
	body, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(directory, "state.json"), body)
}
func writeAccessJSON(out io.Writer, record accessRecord) int {
	if err := json.NewEncoder(out).Encode(record); err != nil {
		return 1
	}
	return 0
}

func accessStatus(ctx context.Context, c config, root, id string, out, stderr io.Writer, client *brokerClient) int {
	fail := func(code int, err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return code }
	entries, err := os.ReadDir(root)
	if err != nil {
		return fail(1, err)
	}
	found := false
	publicKey := string(ssh.MarshalAuthorizedKey(client.signer.PublicKey()))
	for _, entry := range entries {
		if !entry.IsDir() || !requestPattern.MatchString(entry.Name()) || (id != "" && entry.Name() != id) {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		body, err := readFile(filepath.Join(dir, "request.json"), true)
		if err != nil {
			continue
		}
		var request api.CertificateRequest
		if json.Unmarshal(body, &request) != nil || request.RequesterID != c.RequesterID {
			continue
		}
		var binding accessBinding
		bindingBody, bindingErr := readFile(filepath.Join(dir, "binding.json"), true)
		if bindingErr != nil || json.Unmarshal(bindingBody, &binding) != nil || binding.BrokerURL != c.BrokerURL || binding.RequesterPublicKey != publicKey {
			continue
		}
		found = true
		var saved accessRecord
		if savedBody, savedErr := readFile(filepath.Join(dir, "state.json"), true); savedErr == nil && json.Unmarshal(savedBody, &saved) == nil && saved.State == "ready" && saved.ValidBefore <= uint64(time.Now().Unix()) {
			saved.State = "expired"
			removeCredentialFiles(dir)
			if err = writeState(dir, saved); err != nil {
				return fail(1, err)
			}
			if code := writeAccessJSON(out, saved); code != 0 {
				return code
			}
			continue
		}
		ca, err := currentAuthority(ctx, client)
		if err != nil {
			return fail(5, err)
		}
		var state api.State
		if err = client.call(ctx, http.MethodGet, "/v2/requests/"+request.RequestID, nil, &state); err != nil {
			return fail(5, err)
		}
		if state.V != 1 || state.RequestID != request.RequestID || state.CreatedAt != request.CreatedAt || state.ExpiresAt != request.ExpiresAt {
			return fail(5, errors.New("mismatched broker response"))
		}
		record := accessRecord{Request: request, State: state.State, DenialCode: state.DenialCode, DenialReason: state.DenialReason}
		if state.State == "issued" {
			private, err := readFile(filepath.Join(dir, "identity"), true)
			if err != nil {
				return fail(1, err)
			}
			signer, err := ssh.ParsePrivateKey(private)
			if err != nil {
				return fail(1, err)
			}
			cert, err := verifyCertificate([]byte(state.Certificate), request, signer.PublicKey(), ca)
			if err != nil {
				return fail(4, err)
			}
			record.ValidBefore = cert.ValidBefore
			if cert.ValidBefore <= uint64(time.Now().Unix()) {
				record.State = "expired"
				removeCredentialFiles(dir)
			} else {
				if uint64(time.Now().Unix()) < cert.ValidAfter {
					return fail(4, errors.New("certificate is outside its validity window"))
				}
				certificate := ssh.MarshalAuthorizedKey(cert)
				for _, path := range []string{filepath.Join(dir, "identity-cert.pub"), filepath.Join(dir, "identity.pub")} {
					if err = atomicWrite(path, certificate); err != nil {
						return fail(1, err)
					}
				}
				record.State = "ready"
			}
		}
		if err = writeState(dir, record); err != nil {
			return fail(1, err)
		}
		if code := writeAccessJSON(out, record); code != 0 {
			return code
		}
	}
	if !found && id != "" {
		return fail(1, errors.New("unknown request ID"))
	}
	return 0
}

func removeCredentialFiles(directory string) {
	for _, name := range []string{"identity", "identity-cert.pub", "identity.pub"} {
		_ = os.Remove(filepath.Join(directory, name))
	}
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
			err = client.call(ctx, http.MethodPost, "/v2/requests", body, &state)
			if err == nil {
				created = true
			}
		} else {
			err = client.call(ctx, http.MethodGet, "/v2/requests/"+r.RequestID+"?wait=30", nil, &state)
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
