package sealed

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/joshpearce/roger/internal/wire"
)

type vector struct {
	Name       string                  `json:"name"`
	Request    wire.SecretIntentFields `json:"request"`
	PrivateKey []byte                  `json:"privateKey"`
	Plaintext  []byte                  `json:"plaintext"`
	Info       []byte                  `json:"info,omitempty"`
	Sealed     []byte                  `json:"sealed,omitempty"`
}

func readVectors(t *testing.T, path string) []vector {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v []vector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestWriteSealingVectors(t *testing.T) {
	out := os.Getenv("ROGER_SEAL_OUTPUT")
	if out == "" {
		return
	}
	vectors := readVectors(t, os.Getenv("ROGER_SEAL_INPUT"))
	var references []vector
	if path := os.Getenv("ROGER_SEAL_REFERENCE"); path != "" {
		if _, err := os.Stat(path); err == nil {
			references = readVectors(t, path)
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	for i := range vectors {
		v := &vectors[i]
		key, err := ecdh.X25519().NewPrivateKey(v.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		v.Request.RecipientKey = key.PublicKey().Bytes()
		intent, err := wire.NewSecretIntent(v.Request)
		if err != nil {
			t.Fatal(err)
		}
		v.Info = intent.SealingInfo()
		v.Sealed, err = Seal(v.Plaintext, v.Request)
		if err != nil {
			t.Fatal(err)
		}
		for _, ref := range references {
			refIntent, err := wire.NewSecretIntent(ref.Request)
			if err != nil || ref.Name != v.Name || !bytes.Equal(ref.PrivateKey, v.PrivateKey) || !bytes.Equal(ref.Plaintext, v.Plaintext) || !bytes.Equal(ref.Info, v.Info) || !bytes.Equal(refIntent.Message(), intent.Message()) {
				continue
			}
			plain, err := Open(ref.Sealed, v.Request, key)
			if err != nil || !bytes.Equal(plain, v.Plaintext) {
				t.Fatal("invalid reference sealing vector")
			}
			v.Sealed = ref.Sealed
		}
	}
	b, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInteropAndRejection(t *testing.T) {
	for _, producer := range []string{"go", "swift"} {
		vectors := readVectors(t, filepath.Join("..", "..", "fixtures", "vectors", "sealed-"+producer+".json"))
		if len(vectors) != 2 {
			t.Fatal("missing list/release vectors")
		}
		for _, v := range vectors {
			t.Run(producer+"/"+v.Name, func(t *testing.T) {
				key, err := ecdh.X25519().NewPrivateKey(v.PrivateKey)
				if err != nil {
					t.Fatal(err)
				}
				intent, err := wire.NewSecretIntent(v.Request)
				if err != nil || !bytes.Equal(intent.SealingInfo(), v.Info) {
					t.Fatal("context mismatch")
				}
				plain, err := Open(v.Sealed, v.Request, key)
				if err != nil || !bytes.Equal(plain, v.Plaintext) {
					t.Fatal("cross-language open failed")
				}
				for i := range v.Sealed {
					changed := bytes.Clone(v.Sealed)
					changed[i] ^= 1
					if _, err := Open(changed, v.Request, key); err == nil {
						t.Fatalf("accepted mutation at %d", i)
					}
				}
				for field := range 5 {
					r := v.Request
					id, name := "other-item", "Other"
					switch field {
					case 0:
						r.RequestID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
					case 1:
						r.HostID = "other-vault"
					case 2:
						r.ItemID = &id
						if r.ItemName == nil {
							r.ItemName = &name
						}
					case 3:
						r.ItemName = &name
						if r.ItemID == nil {
							r.ItemID = &id
						}
					case 4:
						other, err := ecdh.X25519().GenerateKey(rand.Reader)
						if err != nil {
							t.Fatal(err)
						}
						r.RecipientKey = other.PublicKey().Bytes()
					}
					if _, err := Open(v.Sealed, r, key); err == nil {
						t.Fatalf("accepted changed context field %d", field)
					}
				}
				fresh, err := Seal(v.Plaintext, v.Request)
				if err != nil || bytes.Equal(fresh[:32], v.Sealed[:32]) {
					t.Fatal("encapsulation not fresh")
				}
				wrongKey, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				wrongRequest := v.Request
				wrongRequest.RecipientKey = wrongKey.PublicKey().Bytes()
				if _, err := Open(v.Sealed, wrongRequest, wrongKey); err == nil {
					t.Fatal("wrong private key opened ciphertext")
				}
				for _, invalid := range [][]byte{v.Sealed[:len(v.Sealed)-1], v.Sealed[:31], append(bytes.Clone(v.Sealed), 0)} {
					if _, err := Open(invalid, v.Request, key); err == nil {
						t.Fatal("accepted truncated or extended ciphertext")
					}
				}
				for _, size := range []int{0, MaxPlaintext} {
					p := bytes.Repeat([]byte{0x41}, size)
					sealed, err := Seal(p, v.Request)
					if err != nil || len(sealed) != size+Overhead {
						t.Fatal("seal boundary")
					}
					opened, err := Open(sealed, v.Request, key)
					if err != nil || !bytes.Equal(opened, p) {
						t.Fatal("round trip")
					}
				}
				if _, err := Seal(make([]byte, MaxPlaintext+1), v.Request); err == nil {
					t.Fatal("oversize plaintext")
				}
				for _, size := range []int{0, 47, len(v.Sealed) - 1, MaxPlaintext + Overhead + 1} {
					if _, err := Open(make([]byte, size), v.Request, key); err == nil {
						t.Fatal("invalid ciphertext size accepted")
					}
				}
				for _, recipient := range [][]byte{nil, make([]byte, 31), make([]byte, 32), append([]byte{1}, make([]byte, 31)...), make([]byte, 33)} {
					r := v.Request
					r.RecipientKey = recipient
					if _, err := Seal(v.Plaintext, r); err == nil {
						t.Fatal("invalid recipient accepted")
					}
				}
				if _, err := Open(v.Sealed, v.Request, nil); err == nil {
					t.Fatal("nil key accepted")
				}
			})
		}
	}
}
