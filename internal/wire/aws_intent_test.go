package wire

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
)

type awsVector struct {
	Name    string          `json:"name"`
	Fields  AWSIntentFields `json:"fields"`
	Message []byte          `json:"message"`
}

func awsVectors(t *testing.T) []awsVector {
	t.Helper()
	var v []awsVector
	readJSON(t, "../../fixtures/vectors/aws-intent.json", &v)
	return v
}
func TestAWSIntentVectors(t *testing.T) {
	for _, v := range awsVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			i, err := NewAWSIntent(v.Fields)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(i.Message(), v.Message) {
				t.Fatal("canonical bytes differ")
			}
			message := i.Message()
			message[0] ^= 1
			if bytes.Equal(message, i.Message()) {
				t.Fatal("mutable message")
			}
		})
	}
}
func TestAWSIntentBinding(t *testing.T) {
	f := awsVectors(t)[0].Fields
	original, err := NewAWSIntent(f)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	sig := ed25519.Sign(key, original.Message())
	cases := map[string]func(*AWSIntentFields){
		"id":        func(f *AWSIntentFields) { f.RequestID = strings.Repeat("a", 32) },
		"nonce":     func(f *AWSIntentFields) { f.Nonce = bytes.Repeat([]byte{2}, 32) },
		"audience":  func(f *AWSIntentFields) { f.Audience = "https://other.example" },
		"requester": func(f *AWSIntentFields) { f.RequesterID = "other" },
		"created":   func(f *AWSIntentFields) { f.CreatedAt++ },
		"expires":   func(f *AWSIntentFields) { f.ExpiresAt++ },
		"profile":   func(f *AWSIntentFields) { f.ProfileID = "other" },
		"revision":  func(f *AWSIntentFields) { f.ProfileRevision = bytes.Repeat([]byte{2}, 32) },
		"reason":    func(f *AWSIntentFields) { f.Reason = "Renew cafe\u0301 certificate" },
		"recipient": func(f *AWSIntentFields) { f.RecipientKey = bytes.Repeat([]byte{2}, 32) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			changed := f
			mutate(&changed)
			i, err := NewAWSIntent(changed)
			if err != nil {
				t.Fatal(err)
			}
			if ed25519.Verify(key.Public().(ed25519.PublicKey), i.Message(), sig) {
				t.Fatal("substitution verified")
			}
		})
	}
}
func TestAWSIntentInvalid(t *testing.T) {
	for _, v := range awsInvalidCases() {
		t.Run(v.name, func(t *testing.T) {
			f := awsVectors(t)[0].Fields
			v.mutate(&f)
			if _, err := NewAWSIntent(f); err == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
}
func awsInvalidCases() []struct {
	name   string
	mutate func(*AWSIntentFields)
} {
	return []struct {
		name   string
		mutate func(*AWSIntentFields)
	}{
		{"offline", func(f *AWSIntentFields) { f.Audience = "offline" }},
		{"path", func(f *AWSIntentFields) { f.Audience = "https://broker.example/" }},
		{"duration", func(f *AWSIntentFields) { f.Duration = 3600 }},
		{"nonce", func(f *AWSIntentFields) { f.Nonce = f.Nonce[:31] }},
		{"revision", func(f *AWSIntentFields) { f.ProfileRevision = nil }},
		{"recipient", func(f *AWSIntentFields) { f.RecipientKey = nil }},
		{"id", func(f *AWSIntentFields) { f.RequestID = "bad" }},
		{"profile", func(f *AWSIntentFields) { f.ProfileID = "Bad" }},
		{"requester", func(f *AWSIntentFields) { f.RequesterID = "" }},
		{"underflow", func(f *AWSIntentFields) { f.ExpiresAt = 0 }},
		{"short", func(f *AWSIntentFields) { f.ExpiresAt = f.CreatedAt + 29 }},
		{"long", func(f *AWSIntentFields) { f.ExpiresAt = f.CreatedAt + 301 }},
		{"reason-limit", func(f *AWSIntentFields) { f.Reason = strings.Repeat("é", 129) }},
		{"control", func(f *AWSIntentFields) { f.Reason = "\n" }},
		{"separator", func(f *AWSIntentFields) { f.Reason = "\u2028" }},
		{"invalid-utf8", func(f *AWSIntentFields) { f.Reason = string([]byte{255}) }},
	}
}
func FuzzAWSIntent(f *testing.F) {
	f.Add("https://broker.example", "reason", uint64(120), uint32(900))
	f.Fuzz(func(t *testing.T, audience, reason string, lifetime uint64, duration uint32) {
		fields := AWSIntentFields{RequestID: strings.Repeat("a", 32), Nonce: make([]byte, 32), Audience: audience, RequesterID: "requester", CreatedAt: 1, ExpiresAt: lifetime, ProfileID: "profile", ProfileRevision: make([]byte, 32), Duration: duration, Reason: reason, RecipientKey: make([]byte, 32)}
		_, _ = NewAWSIntent(fields)
	})
}
