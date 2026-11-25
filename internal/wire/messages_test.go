package wire

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
)

type messageVector struct {
	Name      string              `json:"name"`
	Algorithm string              `json:"algorithm"`
	Secret    *SecretIntentFields `json:"secret,omitempty"`
	HTTP      *HTTPAuthFields     `json:"http,omitempty"`
	Message   []byte              `json:"message,omitempty"`
	Info      []byte              `json:"info,omitempty"`
	PublicKey []byte              `json:"publicKey,omitempty"`
	Signature []byte              `json:"signature,omitempty"`
}

func buildVector(v messageVector) ([]byte, []byte, error) {
	if v.Secret != nil && v.HTTP == nil {
		intent, err := NewSecretIntent(*v.Secret)
		if err != nil {
			return nil, nil, err
		}
		return intent.Message(), intent.SealingInfo(), nil
	}
	if v.HTTP != nil && v.Secret == nil {
		m, err := HTTPAuthMessage(*v.HTTP)
		return m, nil, err
	}
	return nil, nil, ErrInvalid
}

// TestWriteMessageVectors emits independently built production messages and
// real signatures. A saved P-256 signature is reused only after verification.
func TestWriteMessageVectors(t *testing.T) {
	output := os.Getenv("ROGER_MESSAGE_OUTPUT")
	if output == "" {
		return
	}
	var vectors, references []messageVector
	readJSON(t, os.Getenv("ROGER_MESSAGE_INPUT"), &vectors)
	if p := os.Getenv("ROGER_MESSAGE_REFERENCE"); p != "" {
		if _, err := os.Stat(p); err == nil {
			readJSON(t, p, &references)
		}
	}
	seed := sha256.Sum256([]byte("roger synthetic Go application fixture key"))
	ed := ed25519.NewKeyFromSeed(seed[:])
	// A fixed, explicitly synthetic P-256 scalar; no real credentials in fixtures.
	d := new(big.Int).SetBytes(seed[:])
	d.Mod(d, new(big.Int).Sub(elliptic.P256().Params().N, big.NewInt(1)))
	d.Add(d, big.NewInt(1))
	ec, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d.FillBytes(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	publicPoint, err := ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	for i := range vectors {
		v := &vectors[i]
		var blob Encoder
		switch v.Algorithm {
		case "ssh-ed25519":
			if err := blob.String([]byte(v.Algorithm)); err != nil {
				t.Fatal(err)
			}
			if err := blob.String(ed.Public().(ed25519.PublicKey)); err != nil {
				t.Fatal(err)
			}
		case "ecdsa-sha2-nistp256":
			for _, b := range [][]byte{[]byte(v.Algorithm), []byte("nistp256"), publicPoint} {
				if err := blob.String(b); err != nil {
					t.Fatal(err)
				}
			}

		default:
			t.Fatal("unknown fixture algorithm")
		}
		v.PublicKey = blob.Bytes()
		if v.HTTP != nil {
			digest := sha256.Sum256(v.PublicKey)
			v.HTTP.Key = "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
		}
		v.Message, v.Info, err = buildVector(*v)
		if err != nil {
			t.Fatal(err)
		}
		if v.Algorithm == "ssh-ed25519" {
			v.Signature = ed25519.Sign(ed, v.Message)
		} else {
			hash := sha256.Sum256(v.Message)
			r, s, err := ecdsa.Sign(rand.Reader, ec, hash[:])
			if err != nil {
				t.Fatal(err)
			}
			v.Signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		}

		if !VerifyApplicationSignature(v.PublicKey, v.Message, v.Signature) {
			t.Fatal("fresh signature failed")
		}
		for _, ref := range references {
			if ref.Name == v.Name && bytes.Equal(ref.Message, v.Message) && bytes.Equal(ref.PublicKey, v.PublicKey) && VerifyApplicationSignature(v.PublicKey, v.Message, ref.Signature) {
				v.Signature = ref.Signature
			}
		}
	}
	data, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(output, append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}

// GOT-008/009, IOP-005: both producers and both signature algorithms, every
// signed field, exact target/body, all wrong domains, and identical HPKE info.
func TestMessageVectors(t *testing.T) {
	for _, producer := range []string{"go", "swift"} {
		var vectors []messageVector
		readJSON(t, "../../fixtures/vectors/messages-"+producer+".json", &vectors)
		for _, v := range vectors {
			t.Run(producer+"/"+v.Name, func(t *testing.T) {
				message, info, err := buildVector(v)
				if err != nil || !bytes.Equal(message, v.Message) || !bytes.Equal(info, v.Info) {
					t.Fatal("message or info differs", err)
				}
				if !VerifyApplicationSignature(v.PublicKey, message, v.Signature) {
					t.Fatal("signature failed")
				}
				decoder, err := NewDecoder(message, 65536+4096)
				if err != nil {
					t.Fatal(err)
				}
				tag, err := decoder.String(64)
				if err != nil {
					t.Fatal(err)
				}
				for _, other := range []string{"roger.http-auth.v1", "roger.request-intent.v2", "roger.secret-intent.v1", "unknown"} {
					if other == string(tag) {
						continue
					}
					var prefix Encoder
					if err := prefix.String([]byte(other)); err != nil {
						t.Fatal(err)
					}
					changed := append(prefix.Bytes(), message[4+len(tag):]...)
					if VerifyApplicationSignature(v.PublicKey, changed, v.Signature) {
						t.Fatal("wrong domain accepted")
					}
				}
				// Every byte, including field lengths and the body digest, is authenticated.
				for i := range message {
					changed := bytes.Clone(message)
					changed[i] ^= 1
					if VerifyApplicationSignature(v.PublicKey, changed, v.Signature) {
						t.Fatal("mutation accepted")
					}
				}
				if v.Secret != nil {
					f := *v.Secret
					mutations := []func(*SecretIntentFields){
						func(f *SecretIntentFields) { f.RequestID = strings.Repeat("f", 32) }, func(f *SecretIntentFields) { f.Audience = "https://other.example" }, func(f *SecretIntentFields) { f.RequesterID += "-2" }, func(f *SecretIntentFields) { f.CreatedAt++ }, func(f *SecretIntentFields) { f.ExpiresAt-- }, func(f *SecretIntentFields) { f.Reason += "!" }, func(f *SecretIntentFields) { f.HostID += "-2" }, func(f *SecretIntentFields) { f.RecipientKey = bytes.Repeat([]byte{42}, 32) }, func(f *SecretIntentFields) {
							id, name := "DifferentItem", "Different name"
							f.ItemID = &id
							f.ItemName = &name
						},
					}
					for _, mutate := range mutations {
						changed := f
						mutate(&changed)
						intent, err := NewSecretIntent(changed)
						if err != nil || VerifyApplicationSignature(v.PublicKey, intent.Message(), v.Signature) {
							t.Fatal("secret field not covered", err)
						}
					}
				}
				if v.HTTP != nil {
					digest := sha256.Sum256(v.PublicKey)
					if v.HTTP.Key != "SHA256:"+base64.RawStdEncoding.EncodeToString(digest[:]) {
						t.Fatal("HTTP fingerprint differs from signing key")
					}
					f := *v.HTTP
					mutations := []func(*HTTPAuthFields){func(f *HTTPAuthFields) { f.Audience = "https://other.example" }, func(f *HTTPAuthFields) { f.Key = "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32)) }, func(f *HTTPAuthFields) { f.Method = "DELETE" }, func(f *HTTPAuthFields) { f.Target += "&wait=1" }, func(f *HTTPAuthFields) { f.TS++ }, func(f *HTTPAuthFields) { f.Body = append(bytes.Clone(f.Body), ' ') }}
					for _, mutate := range mutations {
						changed := f
						mutate(&changed)
						m, err := HTTPAuthMessage(changed)
						if err != nil || VerifyApplicationSignature(v.PublicKey, m, v.Signature) {
							t.Fatal("HTTP field not covered", err)
						}
					}
				}
			})
		}
	}
}

func TestInvalidMessageFields(t *testing.T) {
	var vectors []messageVector
	readJSON(t, "../../fixtures/vectors/messages-inputs.json", &vectors)
	base := *vectors[0].Secret
	for name, mutate := range map[string]func(*SecretIntentFields){
		"request": func(f *SecretIntentFields) { f.RequestID = "bad" }, "host": func(f *SecretIntentFields) { f.HostID = "../bad" }, "requester": func(f *SecretIntentFields) { f.RequesterID = "" }, "origin": func(f *SecretIntentFields) { f.Audience = "offline" }, "short key": func(f *SecretIntentFields) { f.RecipientKey = make([]byte, 31) }, "long key": func(f *SecretIntentFields) { f.RecipientKey = make([]byte, 33) }, "time": func(f *SecretIntentFields) { f.ExpiresAt = 0 }, "short lifetime": func(f *SecretIntentFields) { f.ExpiresAt = f.CreatedAt + 29 }, "long lifetime": func(f *SecretIntentFields) { f.ExpiresAt = f.CreatedAt + 301 }, "reason": func(f *SecretIntentFields) { f.Reason = "\n" }, "half item": func(f *SecretIntentFields) { f.ItemName = nil }, "empty name": func(f *SecretIntentFields) { s := ""; f.ItemName = &s }, "long name": func(f *SecretIntentFields) { s := strings.Repeat("é", 129); f.ItemName = &s }, "control name": func(f *SecretIntentFields) { s := "\u2028"; f.ItemName = &s }, "bad item": func(f *SecretIntentFields) { s := "../item"; f.ItemID = &s },
	} {
		t.Run(name, func(t *testing.T) {
			f := base
			mutate(&f)
			if _, err := NewSecretIntent(f); err == nil {
				t.Fatal("invalid secret accepted")
			}
		})
	}
	for _, v := range vectors {
		if v.HTTP == nil {
			continue
		}
		base := *v.HTTP
		for _, mutate := range []func(*HTTPAuthFields){func(f *HTTPAuthFields) { f.Audience = "offline" }, func(f *HTTPAuthFields) { f.Key = "SHA256:bad" }, func(f *HTTPAuthFields) { f.Key += "=" }, func(f *HTTPAuthFields) { f.Method = "get" }, func(f *HTTPAuthFields) { f.Target = "https://host/path" }, func(f *HTTPAuthFields) { f.Target = "//host/path" }, func(f *HTTPAuthFields) { f.Target = "/path#fragment" }, func(f *HTTPAuthFields) { f.Target = "/a b" }, func(f *HTTPAuthFields) { f.Body = make([]byte, 65537) }} {
			f := base
			mutate(&f)
			if _, err := HTTPAuthMessage(f); err == nil {
				t.Fatal("invalid HTTP accepted")
			}
		}
	}
}

func TestApplicationSignatureBounds(t *testing.T) {
	var vectors []messageVector
	readJSON(t, "../../fixtures/vectors/messages-go.json", &vectors)
	for _, v := range vectors {
		for _, n := range []int{0, 1, 63, 65, 100} {
			if VerifyApplicationSignature(v.PublicKey, v.Message, make([]byte, n)) {
				t.Fatal("bad length accepted")
			}
		}
		if v.Algorithm != "ecdsa-sha2-nistp256" {
			continue
		}
		for _, offset := range []int{0, 32} {
			for _, component := range [][]byte{make([]byte, 32), elliptic.P256().Params().N.FillBytes(make([]byte, 32)), bytes.Repeat([]byte{255}, 32)} {
				sig := bytes.Clone(v.Signature)
				copy(sig[offset:], component)
				if VerifyApplicationSignature(v.PublicKey, v.Message, sig) {
					t.Fatal("invalid scalar accepted")
				}
			}
		}
		for _, blob := range [][]byte{append(bytes.Clone(v.PublicKey), 0), v.PublicKey[:len(v.PublicKey)-1], make([]byte, 100)} {
			if VerifyApplicationSignature(blob, v.Message, v.Signature) {
				t.Fatal("bad key accepted")
			}
		}
	}
}

// Verification parses untrusted key blobs and raw signatures without panics.
func FuzzApplicationSignature(f *testing.F) {
	var vectors []messageVector
	data, err := os.ReadFile("../../fixtures/vectors/messages-go.json")
	if err != nil {
		f.Fatal(err)
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		f.Fatal(err)
	}
	for _, v := range vectors {
		f.Add(v.PublicKey, v.Message, v.Signature)
	}
	f.Fuzz(func(t *testing.T, key, message, signature []byte) {
		if len(message) > 70000 {
			return
		}
		_ = VerifyApplicationSignature(key, message, signature)
	})
}
