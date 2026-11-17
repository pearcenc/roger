package rogercli

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/joshpearce/roger/internal/api"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joshpearce/roger/internal/intents"
	"golang.org/x/crypto/ssh"
)

func awsProfileArgs(out string) []string {
	return []string{"propose-profile",
		"--name", "acme-dns", "--display-name", "ACME DNS", "--sso-url", "https://example.awsapps.com/start",
		"--sso-region", "us-east-2", "--sso-account", "123456789012", "--sso-role", "RogerBootstrap",
		"--region", "us-east-2", "--trust-anchor-arn", "arn:aws:rolesanywhere:us-east-2:123456789012:trust-anchor/00000000-0000-4000-8000-000000000001",
		"--profile-arn", "arn:aws:rolesanywhere:us-east-2:123456789012:profile/00000000-0000-4000-8000-000000000002",
		"--role-arn", "arn:aws:iam::123456789012:role/RogerAcmeDns", "--certificate-ou", "RogerAcmeDns",
		"--expected-scope", "TXT changes for ACME challenges", "--out", out}
}
func TestAWSProposalRequiredFlagsAndLimits(t *testing.T) {
	args := awsProfileArgs("proposal.json")
	for i := 1; i < len(args); i += 2 {
		t.Run(args[i], func(t *testing.T) {
			missing := append([]string{}, args[:i]...)
			missing = append(missing, args[i+2:]...)
			if _, err := parseAWSProposalOptions(missing, io.Discard); err == nil {
				t.Fatal("accepted missing flag")
			}
		})
	}
	for _, extra := range [][]string{{"unexpected"}, {"--endpoint", "https://evil.example"}, {"--duration", "1h"}, {"--lifetime", "299s"}, {"--lifetime", "3601s"}, {"--lifetime", "300.1s"}, {"--grant", "a", "--grant", "a"}, {"--grant", "Bad"}} {
		changed := append(append([]string{}, args...), extra...)
		if _, err := parseAWSProposalOptions(changed, io.Discard); err == nil {
			t.Fatal("accepted invalid options")
		}
	}
}
func TestAWSProposalExport(t *testing.T) {
	path, c := testConfig(t)
	if code := Run(t.Context(), []string{"--config", path, "identity", "init"}, io.Discard, io.Discard); code != 0 {
		t.Fatal("identity setup")
	}
	destination := filepath.Join(filepath.Dir(path), "proposal.json")
	args := append(awsProfileArgs(destination), "--grant", "test-agent")
	run := append([]string{"--config", path, "aws"}, args...)
	var stdout, stderr bytes.Buffer
	if code := Run(t.Context(), run, &stdout, &stderr); code != 0 {
		t.Fatal("export", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Nothing was submitted") {
		t.Fatal("export status omitted transport limitation")
	}
	body, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := intents.ParseAWSProfileProposal(body, c.BrokerURL)
	if err != nil {
		t.Fatal(err)
	}
	if proposal.AuthorID != c.RequesterID || proposal.ExpiresAt-proposal.CreatedAt != 900 || len(proposal.RequestedGrants) != 1 || proposal.RequestedGrants[0] != "test-agent" {
		t.Fatal("incorrect envelope")
	}
	info, err := os.Stat(destination)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe output mode", err)
	}
	client, err := newBrokerClient(c)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := intents.AWSProfileProposal(proposal, c.BrokerURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.signer.PublicKey().Verify(intent.Message(), &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: proposal.IntentSignature}); err != nil {
		t.Fatal(err)
	}
	if code := Run(t.Context(), run, io.Discard, io.Discard); code != 1 {
		t.Fatal("overwrote existing output")
	}
	after, err := os.ReadFile(destination)
	if err != nil || !bytes.Equal(body, after) {
		t.Fatal("existing output changed", err)
	}
	// No key data is serialized into the exported public proposal.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"privateKey", "publicKey", "authorKey", "audience"} {
		if _, ok := fields[name]; ok {
			t.Fatal("unexpected authority field")
		}
	}
}
func TestAWSProposalFreshnessAndCancellation(t *testing.T) {
	path, c := testConfig(t)
	if code := Run(t.Context(), []string{"--config", path, "identity", "init"}, io.Discard, io.Discard); code != 0 {
		t.Fatal("identity setup")
	}
	client, err := newBrokerClient(c)
	if err != nil {
		t.Fatal(err)
	}
	o, err := parseAWSProposalOptions(awsProfileArgs(filepath.Join(filepath.Dir(path), "proposal.json")), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	first, err := buildAWSProfileProposal(o, c.RequesterID, c.BrokerURL, client.signer, 1000, bytes.NewReader(bytes.Repeat([]byte{1}, 48)))
	if err != nil {
		t.Fatal(err)
	}
	second, err := buildAWSProfileProposal(o, c.RequesterID, c.BrokerURL, client.signer, 1000, bytes.NewReader(bytes.Repeat([]byte{2}, 48)))
	if err != nil {
		t.Fatal(err)
	}
	if first.ProposalID == second.ProposalID || bytes.Equal(first.Nonce, second.Nonce) {
		t.Fatal("entropy not used")
	}
	if _, err := buildAWSProfileProposal(o, c.RequesterID, c.BrokerURL, client.signer, math.MaxUint64, bytes.NewReader(make([]byte, 48))); err == nil {
		t.Fatal("time overflow")
	}
	if _, err := buildAWSProfileProposal(o, c.RequesterID, c.BrokerURL, client.signer, 1000, bytes.NewReader(nil)); err == nil {
		t.Fatal("entropy failure ignored")
	}
	o.lifetime = time.Second
	if _, err := buildAWSProfileProposal(o, c.RequesterID, c.BrokerURL, client.signer, 1000, bytes.NewReader(make([]byte, 48))); err == nil {
		t.Fatal("invalid lifetime")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if code := Run(ctx, append([]string{"--config", path, "aws"}, awsProfileArgs(o.out)...), io.Discard, io.Discard); code != 1 {
		t.Fatal("ignored cancellation")
	}
	if _, err := os.Stat(o.out); !os.IsNotExist(err) {
		t.Fatal("cancelled export published a file")
	}
}

func TestAWSProposalOnlineModesAndExactSubmission(t *testing.T) {
	args := awsProfileArgs("export.json")
	if _, err := parseAWSProposalOptions(append(args, "--submit"), io.Discard); err == nil {
		t.Fatal("mixed export/submit accepted")
	}
	online := append(append([]string{}, args[:len(args)-2]...), "--submit")
	o, err := parseAWSProposalOptions(online, io.Discard)
	if err != nil || !o.submit {
		t.Fatal("online flags", err)
	}
	_, c := testConfig(t)
	if err := identity(c, io.Discard); err != nil {
		t.Fatal(err)
	}
	calls := 0
	var submitted []byte
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "POST" || r.URL.Path != "/v1/aws/profile-proposals" || r.Header.Get("Authorization") == "" {
			t.Error("wrong submission")
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if submitted != nil && !bytes.Equal(submitted, data) {
			t.Error("retry changed signed envelope")
		}
		submitted = data
		p, err := intents.ParseAWSProfileProposal(data, c.BrokerURL)
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(api.AWSProposalState{V: 1, ProposalID: p.ProposalID, State: "pending", ExpiresAt: p.ExpiresAt})
	}))
	defer server.Close()
	c.BrokerURL = server.URL
	client, err := newBrokerClient(c)
	if err != nil {
		t.Fatal(err)
	}
	client.client = server.Client()
	p, err := buildAWSProfileProposal(o, c.RequesterID, c.BrokerURL, client.signer, 1000, bytes.NewReader(make([]byte, 48)))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for range 2 {
		if code := submitAWSProposal(t.Context(), client, p, &out, io.Discard); code != 0 {
			t.Fatal("submit", code)
		}
	}
	if calls != 2 || !strings.Contains(out.String(), "broker status") {
		t.Fatal("online status")
	}
}
