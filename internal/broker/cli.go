package broker

import (
	"context"
	"errors"
	"io"

	"github.com/joshpearce/roger/internal/cli"
	"github.com/spf13/cobra"
)

// Run provides the service and local administration commands.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return cli.Execute(ctx, newCommand(stdout, stderr), args)
}

func newCommand(stdout, stderr io.Writer) *cobra.Command {
	root := cli.Root("roger-broker", "Serve and administer the phone approval broker", stdout, stderr)
	phone := cli.Group("phone", "Inspect the paired phone")
	config := cli.Group("config", "Validate private broker configuration")
	root.AddCommand(phone, config)
	for _, name := range []string{"serve", "validate", "list"} {
		var configPath string
		use, description, example := name, "Serve the authenticated approval queue", "roger-broker serve --config /etc/roger/broker.json"
		switch name {
		case "validate":
			description, example = "Validate configuration and push credentials", "roger-broker config validate --config /etc/roger/broker.json"
		case "list":
			description, example = "Show the paired phone and its SSH CA", "roger-broker phone list --config /etc/roger/broker.json"
		}
		c := &cobra.Command{Use: use, Short: description, Example: example, Args: cobra.NoArgs, ValidArgsFunction: cobra.NoFileCompletions}
		c.Flags().StringVar(&configPath, "config", "", "private broker configuration file")
		_ = c.MarkFlagRequired("config")
		c.PreRunE = func(_ *cobra.Command, _ []string) error {
			if configPath == "" {
				return errors.New("--config is required")
			}
			return nil
		}
		c.RunE = func(cmd *cobra.Command, args []string) error {
			if name == "list" {
				return cli.Exit(runPhoneList(cmd.Context(), configPath, stderr))
			}
			return cli.Exit(runService(cmd.Context(), name, configPath, stdout, stderr))
		}
		switch name {
		case "validate":
			config.AddCommand(c)
		case "list":
			phone.AddCommand(c)
		default:
			root.AddCommand(c)
		}
	}
	return root
}
