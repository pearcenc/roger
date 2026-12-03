package pamroger

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckInstallSettings(t *testing.T) {
	ca, err := os.ReadFile("../../fixtures/ca.pub")
	if err != nil {
		t.Fatal(err)
	}
	host, err := os.ReadFile("../../fixtures/leaf.pub")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, origin, host string
		wantError          bool
	}{
		{"valid", "https://broker.example:443", string(host), false},
		{"origin with path", "https://broker.example/path", string(host), true},
		{"wrong host algorithm", "https://broker.example", string(ca), true},
		{"invalid host key", "https://broker.example", "ssh-ed25519 invalid", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings := Settings{
				Version: 1, BrokerOrigin: test.origin, RequesterID: "fixture-requester",
				HostID: "fixture-host", Agent: "agent", RequesterUser: "_roger_request",
				CallbackAccount: "_roger_callback", SSHPort: 2224, TimeoutSeconds: 120,
				PhoneCA: string(ca), HostKey: test.host,
			}
			data, err := json.Marshal(settings)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "settings.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if err := CheckInstallSettings(path); (err != nil) != test.wantError {
				t.Fatalf("CheckInstallSettings returned %v, want error %t", err, test.wantError)
			}
		})
	}
}
