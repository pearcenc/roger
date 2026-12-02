package rogercli

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/joshpearce/roger/internal/cli"
	"github.com/spf13/cobra"
)

type sudoCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type sudoReport struct {
	State                string      `json:"state"`
	Account              string      `json:"account,omitempty"`
	ConfiguredForAccount *bool       `json:"configuredForAccount,omitempty"`
	Agent                string      `json:"configuredAccount,omitempty"`
	Timeout              uint32      `json:"approvalTimeoutSeconds,omitempty"`
	Port                 uint16      `json:"loopbackPort,omitempty"`
	Route                string      `json:"pamRoute"`
	Noninteractive       string      `json:"noninteractiveAuth"`
	Checks               []sudoCheck `json:"checks"`
}

func (r *sudoReport) check(name, state, detail string) {
	r.Checks = append(r.Checks, sudoCheck{name, state, detail})
}
func sudoCommand(out io.Writer) *cobra.Command {
	group := cli.Group("sudo", "Inspect local macOS sudo integration without authenticating")
	group.GroupID = "discovery"
	for _, name := range []string{"status", "doctor"} {
		cmd := &cobra.Command{Use: name, Args: cobra.NoArgs, Short: "Inspect local Roger sudo configuration", Example: "roger sudo status --json"}
		cmd.Flags().Bool("json", name == "status", "emit machine-readable observations")
		if name == "doctor" {
			cmd.Short = "Diagnose sudo policy, helper, listener and enrollment"
			cmd.Example = "roger sudo doctor"
		}
		cmd.RunE = func(cmd *cobra.Command, _ []string) error {
			r := inspectSudo(cmd.Context(), name == "doctor")
			asJSON, _ := cmd.Flags().GetBool("json")
			if asJSON {
				return json.NewEncoder(out).Encode(r)
			}
			return writeSudoReport(out, r)
		}
		group.AddCommand(cmd)
	}
	return group
}
func writeSudoReport(out io.Writer, r sudoReport) error {
	if _, err := fmt.Fprintf(out, "Roger sudo: %s (account %s, PAM route %s, noninteractive auth %s)\n", r.State, r.Account, r.Route, r.Noninteractive); err != nil {
		return err
	}
	if r.Agent != "" {
		if _, err := fmt.Fprintf(out, "Host configuration: account %s, loopback port %d, approval deadline %d seconds\n", r.Agent, r.Port, r.Timeout); err != nil {
			return err
		}
	}
	for _, c := range r.Checks {
		if _, err := fmt.Fprintf(out, "%s [%s]: %s\n", c.Name, c.Status, c.Detail); err != nil {
			return err
		}
	}
	return nil
}
