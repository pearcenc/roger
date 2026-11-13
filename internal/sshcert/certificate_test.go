package sshcert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "fixtures", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// GOT-007 / IOP-004: independent parsing of ssh-keygen reference inputs.
func TestFixtures(t *testing.T) {
	for _, name := range []string{"one-source", "several-sources"} {
		t.Run(name, func(t *testing.T) {
			certificate, err := ParseText(string(fixture(t, "certs/valid/"+name+".pub")))
			if err != nil {
				t.Fatal(err)
			}
			if certificate.KeyId != "roger:0123456789abcdef0123456789abcdef" || len(certificate.ValidPrincipals) != 1 || certificate.ValidPrincipals[0] != "example:test-host:agent" {
				t.Fatal("unexpected reference fields")
			}
		})
	}
	var cases map[string]string
	if err := json.Unmarshal(fixture(t, "certs/malformed/expected.json"), &cases); err != nil {
		t.Fatal(err)
	}
	for name := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseText(string(fixture(t, "certs/malformed/"+name))); err == nil {
				t.Fatal("malformed certificate accepted")
			}
		})
	}
	if _, err := Parse(make([]byte, 4097)); err == nil {
		t.Fatal("oversize certificate accepted")
	}
}

// A valid signature cannot make an unknown option or bad nesting acceptable.
func TestStrictShapeBeforeSignature(t *testing.T) {
	text := string(fixture(t, "certs/valid/one-source.pub"))
	blob, err := base64.StdEncoding.DecodeString(strings.Fields(text)[1])
	if err != nil {
		t.Fatal(err)
	}
	var raw certificateWire
	if err := ssh.Unmarshal(blob, &raw); err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	raw.CA = signer.PublicKey().Marshal()
	mutations := map[string]func(*certificateWire){
		"missing source": func(w *certificateWire) { w.Critical = nil },
		"missing pty":    func(w *certificateWire) { w.Extensions = nil },
		"flag data": func(w *certificateWire) {
			w.Extensions = ssh.Marshal(&optionWire{Name: "permit-pty", Data: []byte{0, 0, 0, 0}})
		},
		"bad nesting": func(w *certificateWire) {
			w.Critical = ssh.Marshal(&optionWire{Name: "source-address", Data: []byte("192.0.2.0/24")})
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := raw
			mutate(&changed)
			changed.Signature = nil
			prefix := ssh.Marshal(&changed)
			signature, err := signer.Sign(rand.Reader, prefix[:len(prefix)-4])
			if err != nil {
				t.Fatal(err)
			}
			changed.Signature = ssh.Marshal(signature)
			if _, err := Parse(ssh.Marshal(&changed)); err == nil {
				t.Fatal("invalid shape accepted")
			}
		})
	}
}

// Invoked by scripts/interop.sh after the Swift Security.framework CA exports
// fresh artifacts. Ordinary CI needs no Mac, Docker, or private keys here.
func TestSwiftCertificates(t *testing.T) {
	directory := os.Getenv("ROGER_INTEROP_OUTPUT")
	if directory == "" {
		t.Skip("run scripts/interop.sh on macOS for fresh Swift certificates")
	}
	files, err := filepath.Glob(filepath.Join(directory, "cert-*.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1000 {
		t.Fatalf("got %d certificates, want 1000", len(files))
	}
	caText, err := os.ReadFile(filepath.Join(directory, "ca.pub"))
	if err != nil {
		t.Fatal(err)
	}
	ca, _, _, _, err := ssh.ParseAuthorizedKey(caText)
	if err != nil {
		t.Fatal(err)
	}
	leafText, err := os.ReadFile(filepath.Join(directory, "leaf.pub"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, _, _, _, err := ssh.ParseAuthorizedKey(leafText)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := ParseText(string(text))
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(file), err)
		}
		if !bytes.Equal(certificate.Key.Marshal(), leaf.Marshal()) {
			t.Fatal("wrong leaf")
		}
		if !bytes.Equal(certificate.SignatureKey.Marshal(), ca.Marshal()) {
			t.Fatal("wrong CA")
		}
	}
}

func FuzzCertificate(f *testing.F) {
	paths, err := filepath.Glob("../../fixtures/certs/*/*.pub")
	if err != nil {
		f.Fatal(err)
	}
	for _, path := range paths {
		text, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		blob, err := base64.StdEncoding.DecodeString(strings.Fields(string(text))[1])
		if err != nil {
			f.Fatal(err)
		}
		f.Add(blob)
	}
	f.Fuzz(func(t *testing.T, blob []byte) {
		certificate, err := Parse(blob)
		if err != nil {
			return
		}
		again, err := Parse(certificate.Marshal())
		if err != nil || again.KeyId != certificate.KeyId {
			t.Fatal("accepted certificate did not round trip")
		}
	})
}

func FuzzCertificateText(f *testing.F) {
	for _, name := range []string{"one-source", "several-sources"} {
		data, err := os.ReadFile("../../fixtures/certs/valid/" + name + ".pub")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(data))
	}
	f.Add("-----BEGIN OPENSSH PRIVATE KEY-----")
	f.Fuzz(func(t *testing.T, text string) { _, _ = ParseText(text) })
}
