package awsprofile

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

type vector struct {
	Name     string          `json:"name"`
	Body     json.RawMessage `json:"body"`
	Revision []byte          `json:"revision"`
}

func vectors(t *testing.T) []vector {
	t.Helper()
	data, err := os.ReadFile("../../fixtures/vectors/aws-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	var v []vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}
func TestProfileVectors(t *testing.T) {
	for _, v := range vectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			p, err := Parse(v.Body)
			if v.Revision == nil {
				if err == nil {
					t.Fatal("accepted invalid profile")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			revision := p.Revision()
			if !bytes.Equal(revision[:], v.Revision) {
				t.Fatal("revision mismatch")
			}
		})
	}
}
func TestProfileRevisionBindsEverySetting(t *testing.T) {
	p, err := Parse(vectors(t)[0].Body)
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]func(*Fields){
		"id":         func(f *Fields) { f.ProfileID += "x" },
		"display":    func(f *Fields) { f.DisplayName += "x" },
		"sso-url":    func(f *Fields) { f.SSOStartURL = "https://other.awsapps.com/start" },
		"sso-region": func(f *Fields) { f.SSORegion = "us-west-2" },
		"account": func(f *Fields) {
			f.AccountID = "999999999999"
			f.TrustAnchorARN = replaceAccount(f.TrustAnchorARN)
			f.ProfileARN = replaceAccount(f.ProfileARN)
			f.RoleARN = replaceAccount(f.RoleARN)
		},
		"region": func(f *Fields) {
			f.Region = "us-west-2"
			f.TrustAnchorARN = bytesToRegion(f.TrustAnchorARN)
			f.ProfileARN = bytesToRegion(f.ProfileARN)
		},
		"bootstrap": func(f *Fields) { f.BootstrapRole += "x" },
		"anchor":    func(f *Fields) { f.TrustAnchorARN = f.TrustAnchorARN[:len(f.TrustAnchorARN)-1] + "3" },
		"profile":   func(f *Fields) { f.ProfileARN = f.ProfileARN[:len(f.ProfileARN)-1] + "3" },
		"role":      func(f *Fields) { f.RoleARN += "Other" },
		"ou":        func(f *Fields) { f.CertificateOU += "x" },
		"scope":     func(f *Fields) { f.PermissionScope += "x" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			changed := p.Fields()
			mutate(&changed)
			next, err := New(changed)
			if err != nil {
				t.Fatal(err)
			}
			if next.Revision() == p.Revision() {
				t.Fatal("setting not bound")
			}
		})
	}
}
func replaceAccount(s string) string {
	return string(bytes.ReplaceAll([]byte(s), []byte("123456789012"), []byte("999999999999")))
}
func bytesToRegion(s string) string {
	return string(bytes.ReplaceAll([]byte(s), []byte("us-east-2"), []byte("us-west-2")))
}
func TestStrictProfileJSON(t *testing.T) {
	body := vectors(t)[0].Body
	for _, bad := range [][]byte{append([]byte(`{"v":1,`), body[1:]...), append(body, []byte(` {}`)...), bytes.Repeat([]byte(" "), 65537), bytes.Replace(body, []byte(`"profileId"`), []byte(`"ProfileId"`), 1)} {
		if _, err := Parse(bad); err == nil {
			t.Fatal("accepted malformed JSON")
		}
	}
}
func FuzzProfile(f *testing.F) {
	data, err := os.ReadFile("../../fixtures/vectors/aws-profile.json")
	if err != nil {
		f.Fatal(err)
	}
	var entries []vector
	if err := json.Unmarshal(data, &entries); err != nil {
		f.Fatal(err)
	}
	for _, v := range entries {
		f.Add([]byte(v.Body))
	}
	f.Fuzz(func(t *testing.T, data []byte) { _, _ = Parse(data) })
}
