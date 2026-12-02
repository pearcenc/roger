package rogercli

// These adapters retain the existing dependency-injected behavioral cases while
// parsing with the same Cobra definitions used by the public command tree.
import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

func parseAWSProposalOptions(args []string, stderr io.Writer) (awsProposalOptions, error) {
	var o awsProposalOptions
	if len(args) == 0 || args[0] != "propose-profile" {
		return o, errors.New("use aws propose-profile")
	}
	c := awsProposalCommand(&o)
	c.RunE = func(_ *cobra.Command, _ []string) error { return nil }
	c.SilenceErrors, c.SilenceUsage = true, true
	c.SetOut(io.Discard)
	c.SetErr(stderr)
	c.SetArgs(args[1:])
	err := c.Execute()
	return o, err
}

func parseAWSExecOptions(args []string, stderr io.Writer) (awsExecOptions, error) {
	var o awsExecOptions
	c := awsExecCommand(&o)
	c.RunE = func(_ *cobra.Command, _ []string) error { return nil }
	c.SilenceErrors, c.SilenceUsage = true, true
	c.SetOut(io.Discard)
	c.SetErr(stderr)
	c.SetArgs(args)
	err := c.Execute()
	return o, err
}

func parseSecretOptions(args []string, stderr io.Writer) (secretOptions, error) {
	var o secretOptions
	if len(args) == 0 || (args[0] != "vaults" && args[0] != "list" && args[0] != "exec") {
		return o, errors.New("use secrets vaults, list or exec")
	}
	c := secretCommand(args[0], &o)
	c.RunE = func(_ *cobra.Command, _ []string) error { return nil }
	c.SilenceErrors, c.SilenceUsage = true, true
	c.SetOut(io.Discard)
	c.SetErr(stderr)
	c.SetArgs(args[1:])
	err := c.Execute()
	return o, err
}
func secretsWithClient(ctx context.Context, c config, root string, args []string, out, stderr io.Writer, client *brokerClient) int {
	fail := func(code int, err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return code }
	o, err := parseSecretOptions(args, stderr)
	if err != nil {
		return fail(1, err)
	}
	return secretRequest(ctx, c, root, o, out, stderr, client)
}

func onlineWithClient(ctx context.Context, c config, root string, args []string, out, stderr io.Writer, client *brokerClient) int {
	fail := func(code int, err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return code }
	var options requestOptions
	cmd := requestCommand(args[0], &options)
	cmd.RunE = func(_ *cobra.Command, _ []string) error { return nil }
	cmd.SetArgs(args[1:])
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.ExecuteContext(ctx); err != nil {
		return fail(1, err)
	}
	hostID := cmd.Flags().Arg(0)
	return onlineRequest(ctx, c, root, args[0], hostID, options, out, stderr, client)
}
