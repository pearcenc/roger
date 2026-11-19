package broker

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/joshpearce/roger/internal/cli"
	"github.com/spf13/cobra"
)

// Run provides the service and local administration commands.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return cli.Execute(ctx, newCommand(stdout, stderr), args)
}

func newCommand(stdout, stderr io.Writer) *cobra.Command {
	root := cli.Root("roger-broker", "Serve and administer the phone approval broker", stdout, stderr)
	phone := cli.Group("phone", "List or revoke registered phones")
	config := cli.Group("config", "Validate private broker configuration")
	root.AddCommand(phone, config)
	for _, name := range []string{"serve", "pair", "validate", "list", "revoke"} {
		var configPath string
		window := 10 * time.Minute
		use, description, example := name, "Serve the authenticated approval queue", "roger-broker serve --config /etc/roger/broker.json"
		switch name {
		case "pair":
			description, example = "Open a one-phone pairing window", "roger-broker pair --config /etc/roger/broker.json --window 10m"
		case "validate":
			description, example = "Validate configuration and push credentials", "roger-broker config validate --config /etc/roger/broker.json"
		case "list":
			description, example = "List registered phone fingerprints and routes", "roger-broker phone list --config /etc/roger/broker.json"
		case "revoke":
			use, description, example = "revoke PHONE", "Revoke a phone and expire its pending requests", "roger-broker phone revoke SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA --config /etc/roger/broker.json"
		}
		c := &cobra.Command{Use: use, Short: description, Example: example, Args: cobra.NoArgs, ValidArgsFunction: cobra.NoFileCompletions}
		c.Flags().StringVar(&configPath, "config", "", "private broker configuration file")
		_ = c.MarkFlagRequired("config")
		if name == "pair" {
			c.Flags().DurationVar(&window, "window", window, "pairing window (1s to 1h)")
		}
		if name == "revoke" {
			c.Args = func(cmd *cobra.Command, args []string) error {
				if len(args) != 1 || !authFingerprint(args[0]) {
					return errors.New("PHONE must be the transport key SHA256 fingerprint from phone list")
				}
				return nil
			}
		}
		c.PreRunE = func(_ *cobra.Command, _ []string) error {
			if configPath == "" {
				return errors.New("--config is required")
			}
			if name == "pair" && (window < time.Second || window > time.Hour) {
				return errors.New("window must be 1s to 1h")
			}
			return nil
		}
		c.RunE = func(cmd *cobra.Command, args []string) error {
			if name == "list" || name == "revoke" {
				id := ""
				if name == "revoke" {
					id = args[0]
				}
				return cli.Exit(runPhone(cmd.Context(), name, configPath, id, stdout, stderr))
			}
			return cli.Exit(runService(cmd.Context(), name, configPath, window, stdout, stderr))
		}
		switch name {
		case "validate":
			config.AddCommand(c)
		case "list", "revoke":
			phone.AddCommand(c)
		default:
			root.AddCommand(c)
		}
	}
	return root
}
