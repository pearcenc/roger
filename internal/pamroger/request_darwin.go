package pamroger

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"github.com/joshpearce/roger/internal/requester"
	"golang.org/x/crypto/ssh"
)

var errAuthentication = errors.New("sudo authentication failed")

// The privileged parent supplies local facts and waits for the public leaf.
// The requester waits for the parent to pin the complete intent before POST.
type attempt struct {
	ID        string `json:"id"`
	Terminal  string `json:"terminal"`
	CreatedAt uint64 `json:"createdAt"`
	ExpiresAt uint64 `json:"expiresAt"`
}

const ready = 1

func (c config) requestBody(a attempt, leaf ssh.PublicKey) api.SudoRequest {
	return api.SudoRequest{
		Operation: api.SudoOperation, V: 1, RequestID: a.ID, RequesterID: c.RequesterID,
		HostID: c.HostID, Invoker: c.Agent, Terminal: a.Terminal, CallbackAccount: c.CallbackAccount,
		CreatedAt: a.CreatedAt, ExpiresAt: a.ExpiresAt, PublicKey: string(ssh.MarshalAuthorizedKey(leaf)),
	}
}

func requestApproval(ctx context.Context, c config) error {
	if uid, _, err := userIDs(c.RequesterUser); err != nil || uid != uint32(os.Getuid()) || uid != uint32(os.Geteuid()) {
		return errAuthentication
	}
	in := bufio.NewReaderSize(os.Stdin, 1024)
	frame, err := in.ReadSlice('\n')
	var a attempt
	if err != nil || api.Decode(frame, &a) != nil {
		return errAuthentication
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(int64(a.ExpiresAt), 0))
	defer cancel()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer clear(private)
	leaf, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return err
	}
	body := c.requestBody(a, leaf.PublicKey())
	intent, err := intents.Sudo(body, c.BrokerOrigin)
	if err != nil {
		return err
	}
	if _, err := os.Stdout.Write(private.Public().(ed25519.PublicKey)); err != nil {
		return err
	}
	if ack, err := in.ReadByte(); err != nil || ack != ready {
		return errAuthentication
	}
	identity, err := readProtected(configDir+"/requester/identity", uint32(os.Geteuid()), 0077, 8192)
	if err != nil {
		return err
	}
	defer clear(identity)
	signer, err := ssh.ParsePrivateKey(identity)
	if err != nil || signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return errAuthentication
	}
	signature, err := signer.Sign(rand.Reader, intent.Message())
	if err != nil {
		return err
	}
	body.IntentSignature = signature.Blob
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	client := requester.NewHTTPClient()
	state, _, err := requester.WaitForDecision(ctx, func(ctx context.Context, method, target string, data []byte, dst any) error {
		return requester.Call(ctx, client, c.BrokerOrigin, signer, method, target, data, dst)
	}, a.ID, data)
	if err != nil || state.State != "issued" || state.CreatedAt != a.CreatedAt || state.ExpiresAt != a.ExpiresAt {
		return errAuthentication
	}
	cert, err := intents.VerifySudoCertificate(state.Certificate, body, c.BrokerOrigin, ssh.FingerprintSHA256(c.ca), uint64(time.Now().Unix()))
	if err != nil {
		return err
	}
	key, err := ssh.NewCertSigner(cert, leaf)
	if err != nil {
		return err
	}
	return connectCallback(ctx, c, key)
}

func connectCallback(ctx context.Context, c config, signer ssh.Signer) error {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(c.SSHPort)))
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp4", address)
	if err != nil {
		return errAuthentication
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	sshConfig := &ssh.ClientConfig{
		User: c.CallbackAccount, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(c.host), HostKeyAlgorithms: []string{c.host.Type()},
	}
	connection, channels, requests, err := ssh.NewClientConn(conn, address, sshConfig)
	if err != nil {
		return errAuthentication
	}
	client := ssh.NewClient(connection, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return errAuthentication
	}
	defer session.Close()
	session.Stdout, session.Stderr = io.Discard, io.Discard
	if err = session.Run("roger-pam-proof"); err != nil || ctx.Err() != nil {
		return failureAt("requester.callback_session")
	}
	return nil
}
