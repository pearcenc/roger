package requester

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"golang.org/x/crypto/ssh"
)

// This opt-in client uses a private, disposable directory created by the
// integration driver. It exports a synthetic leaf for the container's OpenSSH.
func TestSubmitSudoInterop(t *testing.T) {
	directory := os.Getenv("ROGER_ONLINE_SUDO_DIRECTORY")
	if directory == "" {
		t.Skip("run scripts/online-interop.py --sudo for the isolated sudo flow")
	}
	origin := os.Getenv("ROGER_ONLINE_BROKER")
	if err := ValidateOrigin(origin); err != nil {
		t.Fatal(err)
	}
	identity, err := os.ReadFile(filepath.Join(directory, "identity"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(identity)
	signer, err := ssh.ParsePrivateKey(identity)
	if err != nil {
		t.Fatal("invalid synthetic requester identity")
	}
	caText, err := os.ReadFile(filepath.Join(directory, "ca.pub"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := api.ParsePublicKey(string(caText))
	if err != nil {
		t.Fatal(err)
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	leaf, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	lifetime := 60 * time.Second
	device := os.Getenv("ROGER_ONLINE_SUDO_DEVICE") == "1"
	if device {
		lifetime = 5 * time.Minute
	}
	requesterID := os.Getenv("ROGER_ONLINE_SUDO_REQUESTER")
	if requesterID == "" {
		requesterID = "test-agent"
	}
	req := api.SudoRequest{
		Operation: api.SudoOperation, V: 1, RequestID: hex.EncodeToString(id[:]), RequesterID: requesterID,
		CreatedAt: uint64(now.Unix()), ExpiresAt: uint64(now.Add(lifetime).Unix()), HostID: "test-host",
		Invoker: "sudo-user", CallbackAccount: "agent", Terminal: "/dev/ttys001", PublicKey: string(ssh.MarshalAuthorizedKey(leaf)),
	}
	intent, err := intents.Sudo(req, origin)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signer.Sign(rand.Reader, intent.Message())
	if err != nil {
		t.Fatal(err)
	}
	req.IntentSignature = signature.Blob
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(t.Context(), now.Add(lifetime))
	defer cancel()
	client := NewHTTPClient()
	state, _, err := WaitForDecision(ctx, func(ctx context.Context, method, target string, body []byte, response any) error {
		err := Call(ctx, client, origin, signer, method, target, body, response)
		if device && method == http.MethodPost && err == nil {
			fmt.Printf("DEVICE_REQUEST %s\n", req.RequestID)
		}
		return err
	}, req.RequestID, body)
	if err != nil || state.State != "issued" {
		t.Fatalf("sudo result not issued: %v", err)
	}
	if _, err := intents.VerifySudoCertificate(state.Certificate, req, origin, ssh.FingerprintSHA256(ca), uint64(time.Now().Unix())); err != nil {
		t.Fatal(err)
	}
	key, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key.Bytes)
	handoff := filepath.Join(directory, "public")
	keyText := pem.EncodeToMemory(key)
	defer clear(keyText)
	if err := os.WriteFile(filepath.Join(handoff, "leaf"), keyText, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(handoff, "sudo.pub"), []byte(state.Certificate+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
}
