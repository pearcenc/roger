package intents

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"golang.org/x/crypto/ssh"
)

type proposalVector struct {
	Proposal  api.AWSProfileProposal `json:"proposal"`
	Audience  string                 `json:"audience"`
	Message   []byte                 `json:"message"`
	PublicKey string                 `json:"publicKey,omitempty"`
}

func readProposalVector(t *testing.T, name string) proposalVector {
	t.Helper()
	data, err := os.ReadFile("../../fixtures/vectors/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var v proposalVector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestWriteAWSProposalVector signs independently encoded public bytes with a
// synthetic key. It never generates or uses a deployed identity.
func TestWriteAWSProposalVector(t *testing.T) {
	output := os.Getenv("ROGER_AWS_PROPOSAL_OUTPUT")
	if output == "" {
		return
	}
	v := readProposalVector(t, "aws-proposal-input.json")
	intent, err := AWSProfileProposal(v.Proposal, v.Audience)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(intent.Message(), v.Message) {
		t.Fatal("independent canonical bytes differ")
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	public, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	v.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public)))
	v.Proposal.IntentSignature = ed25519.Sign(key, v.Message)
	encoded, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(output, append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
func TestAWSProposalVector(t *testing.T) {
	v := readProposalVector(t, "aws-proposal-go.json")
	data, err := json.Marshal(v.Proposal)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseAWSProfileProposal(data, v.Audience)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := AWSProfileProposal(r, v.Audience)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(intent.Message(), v.Message) {
		t.Fatal("canonical bytes differ")
	}
	key, err := api.ParsePublicKey(v.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := key.Verify(intent.Message(), &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: r.IntentSignature}); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*api.AWSProfileProposal){
		"id":      func(r *api.AWSProfileProposal) { r.ProposalID = strings.Repeat("a", 32) },
		"nonce":   func(r *api.AWSProfileProposal) { r.Nonce = bytes.Repeat([]byte{4}, 32) },
		"author":  func(r *api.AWSProfileProposal) { r.AuthorID = "other" },
		"created": func(r *api.AWSProfileProposal) { r.CreatedAt++ },
		"expires": func(r *api.AWSProfileProposal) { r.ExpiresAt++ },
		"grants":  func(r *api.AWSProfileProposal) { r.RequestedGrants = []string{"other"} },
		"settings": func(r *api.AWSProfileProposal) {
			r.Profile = bytes.Replace(r.Profile, []byte("ACME DNS"), []byte("Changed name"), 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := r
			mutate(&changed)
			next, err := AWSProfileProposal(changed, v.Audience)
			if err != nil {
				t.Fatal(err)
			}
			if err := key.Verify(next.Message(), &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: r.IntentSignature}); err == nil {
				t.Fatal("substitution verified")
			}
		})
	}
	other, err := AWSProfileProposal(r, "https://other.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := key.Verify(other.Message(), &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: r.IntentSignature}); err == nil {
		t.Fatal("audience substitution verified")
	}
}
func TestAWSProposalBoundary(t *testing.T) {
	v := readProposalVector(t, "aws-proposal-go.json")
	data, err := json.Marshal(v.Proposal)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	for key := range object {
		t.Run(key, func(t *testing.T) {
			for _, null := range []bool{false, true} {
				var changed map[string]json.RawMessage
				if err := json.Unmarshal(data, &changed); err != nil {
					t.Fatal(err)
				}
				if null {
					changed[key] = json.RawMessage("null")
				} else {
					delete(changed, key)
				}
				encoded, err := json.Marshal(changed)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ParseAWSProfileProposal(encoded, v.Audience); err == nil {
					t.Fatal("accepted missing/null field")
				}
			}
		})
	}
	for _, mutate := range []func(*api.AWSProfileProposal){
		func(r *api.AWSProfileProposal) { r.RequestedGrants = []string{"b", "a"} },
		func(r *api.AWSProfileProposal) { r.RequestedGrants = []string{"a", "a"} },
		func(r *api.AWSProfileProposal) { r.RequestedGrants = make([]string, 33) },
		func(r *api.AWSProfileProposal) { r.ExpiresAt = r.CreatedAt - 1 },
		func(r *api.AWSProfileProposal) { r.ExpiresAt = r.CreatedAt + 299 },
		func(r *api.AWSProfileProposal) { r.ExpiresAt = r.CreatedAt + 3601 },
		func(r *api.AWSProfileProposal) {
			var compact bytes.Buffer
			if err := json.Compact(&compact, r.Profile); err != nil {
				t.Fatal(err)
			}
			r.Profile = bytes.Replace(compact.Bytes(), []byte(`"duration":900`), []byte(`"duration":3600`), 1)
		},
	} {
		changed := v.Proposal
		mutate(&changed)
		encoded, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseAWSProfileProposal(encoded, v.Audience); err == nil {
			t.Fatal("accepted invalid proposal")
		}
	}
	for _, bad := range [][]byte{append([]byte(`{"v":1,`), data[1:]...), append([]byte(`{"recipientKey":"AA==",`), data[1:]...), append(data, []byte(` {}`)...), bytes.Replace(data, []byte(`"authorId"`), []byte(`"AuthorId"`), 1), bytes.Repeat([]byte(" "), 65537)} {
		if _, err := ParseAWSProfileProposal(bad, v.Audience); err == nil {
			t.Fatal("accepted invalid boundary")
		}
	}
	var request api.SecretRequest
	if err := api.DecodeV1(data, &request); err == nil {
		t.Fatal("proposal accepted as vault request")
	}
}
func FuzzAWSProposal(f *testing.F) {
	data, err := os.ReadFile("../../fixtures/vectors/aws-proposal-go.json")
	if err != nil {
		f.Fatal(err)
	}
	var v proposalVector
	if err := json.Unmarshal(data, &v); err != nil {
		f.Fatal(err)
	}
	body, err := json.Marshal(v.Proposal)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(body)
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = ParseAWSProfileProposal(data, v.Audience) })
}
