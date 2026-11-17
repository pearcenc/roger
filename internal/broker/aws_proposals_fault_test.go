//go:build faultinject

package broker

import (
	"bytes"
	"os"
	"os/exec"
	"testing"

	"github.com/joshpearce/roger/internal/api"
)

func TestAWSProposalDecisionProcessFaultRecovery(t *testing.T) {
	for _, decision := range []string{"accepted", "denied"} {
		for _, fault := range []string{"drop-before-event", "crash-after-event"} {
			t.Run(decision+"/"+fault, func(t *testing.T) {
				b := setupBroker(t)
				b.register(t)
				p := b.awsProposal(t, "f")
				requireCode(t, b.call(t, b.requester, "POST", awsProposalRoute, encoded(t, p)), 201)
				target := awsProposalRoute + "/" + p.ProposalID + "/decision"
				body := encoded(t, api.AWSProposalDecision{V: 1, Decision: decision})
				req := b.signed(t, b.phone, "POST", target, body)
				command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestFaultChild$")
				command.Env = append(os.Environ(), "ROGER_FAULT_CHILD=1", "ROGER_FAULT=result-"+fault)
				command.Stdin = bytes.NewReader(encoded(t, faultInput{b.config, target, req.Header.Get("Authorization"), body}))
				output, err := command.CombinedOutput()
				if fault == "crash-after-event" {
					if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 86 {
						t.Fatalf("crash: %v %s", err, output)
					}
				} else if err != nil {
					t.Fatalf("drop: %v %s", err, output)
				}
				restartBroker(t, b)
				requireCode(t, b.call(t, b.phone, "POST", target, body), 200)
				requireCode(t, b.call(t, b.phone, "POST", target, body), 200)
				conflict := "accepted"
				if decision == "accepted" {
					conflict = "denied"
				}
				requireCode(t, b.call(t, b.phone, "POST", target, encoded(t, api.AWSProposalDecision{V: 1, Decision: conflict})), 409)
			})
		}
	}
}
