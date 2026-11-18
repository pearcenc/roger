package sealed

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"

	"github.com/joshpearce/roger/internal/wire"
)

func TestAWSRoundTripAndContextBinding(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := wire.AWSIntentFields{RequestID: "0123456789abcdef0123456789abcdef", Nonce: bytes.Repeat([]byte{1}, 32),
		Audience: "https://broker.example", RequesterID: "requester", CreatedAt: 1000, ExpiresAt: 1300,
		ProfileID: "acme-dns", ProfileRevision: bytes.Repeat([]byte{2}, 32), Duration: 900,
		Reason: "test", RecipientKey: key.PublicKey().Bytes()}
	plaintext := []byte(`{"v":1,"synthetic":"credential"}`)
	ciphertext, err := SealAWS(plaintext, r)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenAWS(ciphertext, r, key)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatal("round trip failed", err)
	}
	for i, mutate := range []func(*wire.AWSIntentFields){
		func(v *wire.AWSIntentFields) { v.RequestID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
		func(v *wire.AWSIntentFields) { v.Audience = "https://other.example" },
		func(v *wire.AWSIntentFields) { v.ProfileID = "other" },
		func(v *wire.AWSIntentFields) { v.ProfileRevision = bytes.Repeat([]byte{3}, 32) },
	} {
		changed := r
		mutate(&changed)
		if _, err := OpenAWS(ciphertext, changed, key); err == nil {
			t.Fatalf("accepted changed context %d", i)
		}
	}
}
