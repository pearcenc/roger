package intents

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

type awsRequestVector struct {
	Request   api.AWSRequest `json:"request"`
	Audience  string         `json:"audience"`
	PublicKey string         `json:"publicKey"`
	Message   []byte         `json:"message"`
}

func loadAWSVector(t *testing.T) awsRequestVector {
	t.Helper()
	data, err := os.ReadFile("../../fixtures/vectors/aws-request-go.json")
	if err != nil {
		t.Fatal(err)
	}
	var v awsRequestVector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestWriteAWSRequestVector generates a public signed boundary fixture from the
// independent canonical vector. The seed is synthetic, never a deployed identity.
func TestWriteAWSRequestVector(t *testing.T) {
	output := os.Getenv("ROGER_AWS_VECTOR_OUTPUT")
	if output == "" {
		return
	}
	data, err := os.ReadFile("../../fixtures/vectors/aws-intent.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Fields  wire.AWSIntentFields `json:"fields"`
		Message []byte               `json:"message"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	f := vectors[0].Fields
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	public, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	v := awsRequestVector{Audience: f.Audience, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public))), Message: vectors[0].Message,
		Request: api.AWSRequest{V: 1, Operation: "aws-session", RequestID: f.RequestID, Nonce: f.Nonce, RequesterID: f.RequesterID, CreatedAt: f.CreatedAt, ExpiresAt: f.ExpiresAt, ProfileID: f.ProfileID, ProfileRevision: f.ProfileRevision, Duration: f.Duration, Reason: f.Reason, RecipientKey: f.RecipientKey, IntentSignature: ed25519.Sign(key, vectors[0].Message)}}
	encoded, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(output, append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
func TestAWSBoundary(t *testing.T) {
	v := loadAWSVector(t)
	data, err := json.Marshal(v.Request)
	if err != nil {
		t.Fatal(err)
	}
	request, err := ParseAWS(data, v.Audience)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := AWS(request, v.Audience)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(intent.Message(), v.Message) {
		t.Fatal("message differs")
	}
	key, err := api.ParsePublicKey(v.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := key.Verify(intent.Message(), &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: request.IntentSignature}); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"publicKey", "account", "sourceAddresses", "durationSeconds", "hostId", "itemId", "itemName", "audience"} {
		t.Run("mixed/"+field, func(t *testing.T) {
			changed := append([]byte(`{"`+field+`":"unexpected",`), data[1:]...)
			if _, err := ParseAWS(changed, v.Audience); err == nil {
				t.Fatal("accepted mixed request")
			}
		})
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	for field := range object {
		t.Run("required/"+field, func(t *testing.T) {
			for _, null := range []bool{false, true} {
				var changed map[string]json.RawMessage
				if err := json.Unmarshal(data, &changed); err != nil {
					t.Fatal(err)
				}
				if null {
					changed[field] = json.RawMessage("null")
				} else {
					delete(changed, field)
				}
				encoded, err := json.Marshal(changed)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ParseAWS(encoded, v.Audience); err == nil {
					t.Fatal("accepted absent/null field")
				}
			}
		})
	}
	for name, replacement := range map[string]string{"operation": "vault", "v": "2", "duration": "3600", "nonce": "AA==", "profileRevision": "AA==", "recipientKey": "AA==", "intentSignature": "AA=="} {
		t.Run("invalid/"+name, func(t *testing.T) {
			var changed map[string]json.RawMessage
			if err := json.Unmarshal(data, &changed); err != nil {
				t.Fatal(err)
			}
			value, err := json.Marshal(replacement)
			if err != nil {
				t.Fatal(err)
			}
			if name == "v" || name == "duration" {
				value = []byte(replacement)
			}
			changed[name] = value
			encoded, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseAWS(encoded, v.Audience); err == nil {
				t.Fatal("accepted invalid field")
			}
		})
	}
	for _, bad := range [][]byte{append([]byte(`{"v":1,`), data[1:]...), bytes.Replace(data, []byte(`"reason"`), []byte(`"Reason"`), 1), append(data, []byte(` {}`)...), bytes.Repeat([]byte(" "), 65537)} {
		if _, err := ParseAWS(bad, v.Audience); err == nil {
			t.Fatal("accepted invalid JSON boundary")
		}
	}
	// The existing route shapes must keep rejecting AWS, even with recipientKey.
	var secret api.SecretRequest
	if err := api.DecodeV1(data, &secret); err == nil {
		t.Fatal("AWS accepted as vault")
	}
	var certificate api.CertificateRequest
	if err := api.DecodeV1(data, &certificate); err == nil {
		t.Fatal("AWS accepted as SSH")
	}
	if !strings.Contains(request.String(), "redacted") {
		t.Fatal("request diagnostics not redacted")
	}
	// Canonical base64 forbids whitespace even if Go's decoder would ignore it.
	text := base64.StdEncoding.EncodeToString(request.Nonce)
	bad := bytes.Replace(data, []byte(text), []byte(text[:4]+`\n`+text[4:]), 1)
	if _, err := ParseAWS(bad, v.Audience); err == nil {
		t.Fatal("accepted base64 newline")
	}
}
func FuzzAWSRequest(f *testing.F) {
	data, err := os.ReadFile("../../fixtures/vectors/aws-request-go.json")
	if err != nil {
		f.Fatal(err)
	}
	var v awsRequestVector
	if err := json.Unmarshal(data, &v); err != nil {
		f.Fatal(err)
	}
	body, err := json.Marshal(v.Request)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(body)
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = ParseAWS(data, v.Audience) })
}
