//go:build faultinject

package broker

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/joshpearce/roger/internal/api"
)

func TestSecretProcessFaultRecovery(t *testing.T) {
	for _, action := range []string{"crash", "drop"} {
		for _, point := range []string{"before-event", "after-event"} {
			t.Run(action+"/"+point, func(t *testing.T) {
				b := secretBroker(t)
				r, _ := b.secret(t, "a", true)
				requireCode(t, b.call(t, b.requester, "POST", "/v2/requests", encoded(t, r)), 201)
				cipher := bytes.Repeat([]byte{0x42}, 49)
				value := base64.StdEncoding.EncodeToString(cipher)
				body := encoded(t, api.Decision{V: 1, Decision: "approved", SealedResult: &value})
				target := "/v2/approvals/" + r.RequestID + "/result"
				request := b.signed(t, b.phone, "POST", target, body)
				command := exec.Command(os.Args[0], "-test.run=^TestFaultChild$")
				command.Env = append(os.Environ(), "ROGER_FAULT_CHILD=1", "ROGER_FAULT=result-"+action+"-"+point)
				command.Stdin = bytes.NewReader(encoded(t, faultInput{b.config, target, request.Header.Get("Authorization"), body}))
				var output, diagnostics bytes.Buffer
				command.Stdout = &output
				command.Stderr = &diagnostics
				err := command.Run()
				if action == "crash" {
					if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 86 {
						t.Fatalf("crash: %v %s", err, &diagnostics)
					}
				} else if err != nil {
					t.Fatalf("drop: %v %s", err, &diagnostics)
				}
				want := 0
				if point == "after-event" {
					want = 1
				}
				if strings.Count(output.String(), `"event":"secret.result.stored"`) != want {
					t.Fatal("fault audit count")
				}
				for _, private := range []string{value, r.Reason, *r.ItemName} {
					if strings.Contains(output.String(), private) || strings.Contains(diagnostics.String(), private) {
						t.Fatal("fault leaked payload")
					}
				}
				restartBroker(t, b)
				for range 2 {
					requireCode(t, b.call(t, b.phone, "POST", target, body), 200)
				}
				stored, err := b.store.getRequest(t.Context(), r.RequestID)
				if err != nil || stored.State != "released" || !bytes.Equal(stored.Sealed, cipher) || stored.SealedDigest.String != digest(cipher) {
					t.Fatal("fault lost artifact", err)
				}
				if len(auditEvents(t, b.logs.String(), "secret.result.stored")) != 0 {
					t.Fatal("retry reconstructed event")
				}
				b.clock.Store(r.ExpiresAt)
				requireCode(t, b.call(t, b.requester, "GET", "/v2/requests/"+r.RequestID, nil), 200)
				stored, err = b.store.getRequest(t.Context(), r.RequestID)
				if err != nil || len(stored.Sealed) != 0 || stored.SealedDigest.String != digest(cipher) {
					t.Fatal("fault artifact failed expiry", err)
				}
			})
		}
	}
}
