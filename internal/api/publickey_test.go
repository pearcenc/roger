package api

import (
	"os"
	"strings"
	"testing"
)

func fixtureKey(t testing.TB, name string) string {
	t.Helper()
	body, err := os.ReadFile("../../fixtures/" + name + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(body))
}
func TestBarePublicKeys(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"leaf", "ca"} {
		text := fixtureKey(t, name)
		for _, suffix := range []string{"", " comment", "\n", "\r\n"} {
			if _, err := ParsePublicKey(text + suffix); err != nil {
				t.Fatal(name, suffix, err)
			}
		}
	}
	leaf, ca := fixtureKey(t, "leaf"), fixtureKey(t, "ca")
	for _, text := range []string{"from=\"127.0.0.1\" " + leaf, "command=\"id\" " + ca, leaf + "\n" + ca, leaf + "\tcomment", strings.TrimRight(strings.Join(strings.Fields(ca)[:2], " "), "="), "-----BEGIN OPENSSH PRIVATE KEY-----", strings.Repeat("x", 8193)} {
		if _, err := ParsePublicKey(text); err == nil {
			t.Fatal("accepted non-bare or malformed key")
		}
	}
}
func FuzzPublicKey(f *testing.F) {
	for _, name := range []string{"leaf", "ca"} {
		f.Add(fixtureKey(f, name))
	}
	f.Add("ssh-ed25519 AAAA")
	f.Fuzz(func(t *testing.T, text string) { _, _ = ParsePublicKey(text) })
}
