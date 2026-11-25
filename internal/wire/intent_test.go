package wire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type intentVector struct {
	Name      string                  `json:"name"`
	Fields    CertificateIntentFields `json:"fields"`
	Message   []byte                  `json:"message"`
	PublicKey string                  `json:"publicKey"`
	Signature []byte                  `json:"signature"`
}

func readJSON(t *testing.T, path string, result any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, result); err != nil {
		t.Fatal(err)
	}
}
func baseFields(t *testing.T) CertificateIntentFields {
	t.Helper()
	var vectors []intentVector
	readJSON(t, "../../fixtures/vectors/certificate-inputs.json", &vectors)
	return vectors[0].Fields
}

// TestWriteCertificateVectors is the fixture generator entry point, not a test
// shortcut: normal verification always consumes both independently produced sets.
func TestWriteCertificateVectors(t *testing.T) {
	output := os.Getenv("ROGER_VECTOR_OUTPUT")
	if output == "" {
		return
	}
	var vectors []intentVector
	readJSON(t, os.Getenv("ROGER_VECTOR_INPUT"), &vectors)
	seed := sha256.Sum256([]byte("roger synthetic Go certificate intent fixture key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	var public Encoder
	if err := public.String([]byte("ssh-ed25519")); err != nil {
		t.Fatal(err)
	}
	if err := public.String(key.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	for i := range vectors {
		intent, err := NewCertificateIntent(vectors[i].Fields)
		if err != nil {
			t.Fatal(err)
		}
		vectors[i].Message = intent.Message()
		vectors[i].Signature = ed25519.Sign(key, vectors[i].Message)
		vectors[i].PublicKey = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(public.Bytes())
	}
	data, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(output, append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}

// SWT-011/GOT-008/IOP-005 (certificate-intent subset).
func TestCertificateVectors(t *testing.T) {
	for _, producer := range []string{"go", "swift"} {
		var vectors []intentVector
		readJSON(t, "../../fixtures/vectors/certificate-"+producer+".json", &vectors)
		for _, vector := range vectors {
			t.Run(producer+"/"+vector.Name, func(t *testing.T) {
				intent, err := NewCertificateIntent(vector.Fields)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(intent.Message(), vector.Message) {
					t.Fatal("canonical bytes differ")
				}
				keyBlob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(vector.PublicKey, "ssh-ed25519 "))
				if err != nil {
					t.Fatal(err)
				}
				d, err := NewDecoder(keyBlob, 128)
				if err != nil {
					t.Fatal(err)
				}
				algorithm, err := d.String(32)
				if err != nil || string(algorithm) != "ssh-ed25519" {
					t.Fatal("invalid fixture key")
				}
				public, err := d.String(32)
				if err != nil || len(public) != 32 || d.End() != nil {
					t.Fatal("invalid fixture key")
				}
				if !ed25519.Verify(public, intent.Message(), vector.Signature) {
					t.Fatal("signature does not verify")
				}
				mutations := []func(*CertificateIntentFields){
					func(f *CertificateIntentFields) { f.Account = "deploy" },
					func(f *CertificateIntentFields) { f.DurationSeconds = 601 },
					func(f *CertificateIntentFields) { f.SourceAddresses = []string{"203.0.113.0/24"} },
					func(f *CertificateIntentFields) { f.Audience = "https://other.example" },
					func(f *CertificateIntentFields) { f.RequestID = strings.Repeat("f", 32) },
					func(f *CertificateIntentFields) { f.RequesterID = "other" },
					func(f *CertificateIntentFields) { f.HostID = "other" },
					func(f *CertificateIntentFields) { f.CreatedAt++ },
					func(f *CertificateIntentFields) { f.ExpiresAt-- },
					func(f *CertificateIntentFields) { f.Reason += "!" },
					func(f *CertificateIntentFields) { f.LeafKey = bytes.Repeat([]byte{42}, 32) },
				}
				for _, mutate := range mutations {
					fields := vector.Fields
					mutate(&fields)
					changed, err := NewCertificateIntent(fields)
					if err != nil {
						t.Fatal(err)
					}
					if ed25519.Verify(public, changed.Message(), vector.Signature) {
						t.Fatal("changed field verified")
					}
				}
				for _, tag := range []string{"roger.request-intent.v1", "roger.secret-intent.v1", "roger.http-auth.v1", "unknown"} {
					wrongDomain := bytes.Replace(intent.Message(), []byte("roger.request-intent.v2"), []byte(tag), 1)
					if ed25519.Verify(public, wrongDomain, vector.Signature) {
						t.Fatal("changed domain verified")
					}
				}
			})
		}
	}
}

func TestSourceAddresses(t *testing.T) {
	var cases []struct {
		Addresses []string
		Valid     bool
	}
	readJSON(t, "../../fixtures/vectors/source-addresses.json", &cases)
	for i, tc := range cases {
		_, err := ParseSourceAddresses(tc.Addresses)
		if (err == nil) != tc.Valid {
			t.Errorf("case %d: validity = %v", i, err == nil)
		}
	}
	for _, values := range [][]string{
		{"192.0.2.0/24", "192.0.2.0/32"},
		{"0.0.0.0/0", "128.0.0.0/1", "255.255.255.255/32"},
	} {
		if _, err := ParseSourceAddresses(values); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ParseSourceAddresses([]string{"192.0.2.0/32", "192.0.2.0/24"}); err == nil {
		t.Fatal("descending prefix accepted")
	}
	// Use the fixture's 33-entry case to test the inclusive upper bound.
	maximum := cases[len(cases)-1].Addresses[:32]
	if _, err := ParseSourceAddresses(maximum); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidCertificateFields(t *testing.T) {
	cases := map[string]func(*CertificateIntentFields){
		"account missing":     func(f *CertificateIntentFields) { f.Account = "" },
		"account option":      func(f *CertificateIntentFields) { f.Account = "-root" },
		"account uppercase":   func(f *CertificateIntentFields) { f.Account = "Root" },
		"account too long":    func(f *CertificateIntentFields) { f.Account = strings.Repeat("a", 33) },
		"missing sources":     func(f *CertificateIntentFields) { f.SourceAddresses = nil },
		"request ID":          func(f *CertificateIntentFields) { f.RequestID = strings.Repeat("A", 32) },
		"host ID":             func(f *CertificateIntentFields) { f.HostID = "../host" },
		"requester ID":        func(f *CertificateIntentFields) { f.RequesterID = "" },
		"short leaf":          func(f *CertificateIntentFields) { f.LeafKey = f.LeafKey[:31] },
		"backward time":       func(f *CertificateIntentFields) { f.ExpiresAt = f.CreatedAt - 1 },
		"short lifetime":      func(f *CertificateIntentFields) { f.ExpiresAt = f.CreatedAt + 29 },
		"long lifetime":       func(f *CertificateIntentFields) { f.ExpiresAt = f.CreatedAt + 301 },
		"overflow lifetime":   func(f *CertificateIntentFields) { f.ExpiresAt = ^uint64(0) },
		"reason control":      func(f *CertificateIntentFields) { f.Reason = "hello\n" },
		"reason separator":    func(f *CertificateIntentFields) { f.Reason = "\u2028" },
		"reason invalid UTF8": func(f *CertificateIntentFields) { f.Reason = string([]byte{0xff}) },
		"reason bytes":        func(f *CertificateIntentFields) { f.Reason = strings.Repeat("é", 129) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			fields := baseFields(t)
			mutate(&fields)
			if _, err := NewCertificateIntent(fields); err == nil {
				t.Fatal("invalid fields accepted")
			}
		})
	}
	for _, value := range []string{"", "http://broker.example", "https://user@broker.example", "https://broker.example/", "https://broker.example?", "https://broker.example#", "https://broker.example/path"} {
		fields := baseFields(t)
		fields.Audience = value
		if _, err := NewCertificateIntent(fields); err == nil {
			t.Fatal("invalid origin accepted")
		}
	}
	fields := baseFields(t)
	fields.Account = "_" + strings.Repeat("a", 31)
	fields.Reason = strings.Repeat("é", 128)
	fields.ExpiresAt = fields.CreatedAt + 30
	if _, err := NewCertificateIntent(fields); err != nil {
		t.Fatal(err)
	}
}

func TestIntentDoesNotAliasInputOrOutput(t *testing.T) {
	fields := baseFields(t)
	intent, err := NewCertificateIntent(fields)
	if err != nil {
		t.Fatal(err)
	}
	before := intent.Message()
	fields.LeafKey[0] ^= 1
	fields.SourceAddresses[0] = "0.0.0.0/0"
	output := intent.Message()
	output[0] ^= 1
	if !bytes.Equal(before, intent.Message()) {
		t.Fatal("intent bytes changed")
	}
}

func FuzzSourceAddresses(f *testing.F) {
	var cases []struct{ Addresses []string }
	data, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "vectors", "source-addresses.json"))
	if err != nil {
		f.Fatal(err)
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		f.Fatal(err)
	}
	for _, tc := range cases {
		f.Add(strings.Join(tc.Addresses, ","))
	}
	f.Fuzz(func(t *testing.T, value string) {
		parsed, err := ParseSourceAddresses(strings.Split(value, ","))
		if err != nil {
			return
		}
		if parsed.String() != value {
			t.Fatal("input was normalized")
		}
	})
}
