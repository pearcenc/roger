package rogercli

import (
	"errors"
	"io"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/joshpearce/roger/internal/cli"
	"github.com/spf13/cobra"
)

// validRequestText rejects metadata that the signed wire contract cannot carry,
// before config loading or key generation. Empty reasons remain valid.
func validRequestText(s string) bool {
	if len(s) > 256 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}

func discoverCommand(vault *string) *cobra.Command {
	c := &cobra.Command{Use: "discover", Short: "Read the last published vault metadata snapshot", Example: "roger secrets discover --vault infra", ValidArgsFunction: cobra.NoFileCompletions}
	c.Flags().StringVar(vault, "vault", "", "vault entry ID")
	c.Args = func(cmd *cobra.Command, args []string) error {
		if err := cobra.NoArgs(cmd, args); err != nil {
			return err
		}
		if *vault != "" && !idPattern.MatchString(*vault) {
			return errors.New("invalid --vault")
		}
		return nil
	}
	return c
}

func newCommand(out, stderr io.Writer) *cobra.Command {
	root := cli.Root("roger", "Request access with fresh phone approval", out, stderr)
	root.Long = "Roger requests SSH access, private vault releases and AWS credentials. SSH certificates may be reused within their approved login window; other access requests need fresh phone approval.\n\nExit codes: 0 success; 1 usage/configuration; 2 denied; 3 expired; 4 result check failed; 5 broker/network. SSH and exec commands preserve child exit statuses."
	root.AddGroup(&cobra.Group{ID: "setup", Title: "Setup:"}, &cobra.Group{ID: "ssh", Title: "SSH:"}, &cobra.Group{ID: "secrets", Title: "Secrets:"}, &cobra.Group{ID: "aws", Title: "AWS:"}, &cobra.Group{ID: "discovery", Title: "CLI discovery:"})
	root.SetHelpCommandGroupID("discovery")
	for _, cmd := range root.Commands() {
		cmd.GroupID = "discovery"
	}
	env := &commandEnvironment{configPath: "~/.config/roger/roger.json", out: out, stderr: stderr}
	root.PersistentFlags().StringVar(&env.configPath, "config", env.configPath, "private requester configuration file")
	env.addSetup(root)
	env.addSSH(root)
	root.AddCommand(env.secrets(), env.aws())
	return root
}

type commandEnvironment struct {
	configPath  string
	out, stderr io.Writer
}

func (e *commandEnvironment) path() (string, error) { return expand(e.configPath) }
func (e *commandEnvironment) load(sweepRuntime bool) (config, string, error) {
	p, err := e.path()
	if err != nil {
		return config{}, "", err
	}
	c, err := loadConfig(p)
	if err != nil {
		return c, "", err
	}
	runtime := runtimeDir(p)
	if sweepRuntime {
		err = sweep(runtime, time.Now())
	}
	return c, runtime, err
}

func (e *commandEnvironment) addSetup(root *cobra.Command) {
	var registration registerOptions
	register := &cobra.Command{Use: "register", Short: "Enroll a requester with the phone", Example: "roger register --broker https://broker.example --name 'Example agent'", Args: cobra.NoArgs, GroupID: "setup", ValidArgsFunction: cobra.NoFileCompletions}
	register.Flags().StringVar(&registration.origin, "broker", "", "HTTPS broker origin for first registration")
	register.Flags().StringVar(&registration.label, "name", "", "requester name shown on the phone")
	register.Flags().StringVar(&registration.id, "id", "", "requester ID (generated when omitted)")
	register.Flags().StringVar(&registration.ca, "ca", "", "CA fingerprint selecting a phone")
	register.PreRunE = func(_ *cobra.Command, _ []string) error {
		if registration.origin != "" {
			if err := validateBrokerOrigin(registration.origin); err != nil {
				return err
			}
		}
		if registration.id != "" && !idPattern.MatchString(registration.id) {
			return errors.New("invalid --id")
		}
		if len(registration.label) > 256 {
			return errors.New("--name must be at most 256 bytes")
		}
		return nil
	}
	register.RunE = func(cmd *cobra.Command, _ []string) error {
		p, err := e.path()
		if err != nil {
			return err
		}
		return cli.Exit(registerRequester(cmd.Context(), p, registration, e.out, e.stderr))
	}
	root.AddCommand(register)
	identityGroup := cli.Group("identity", "Manage the requester identity")
	identityGroup.GroupID = "setup"
	init := &cobra.Command{Use: "init", Short: "Create a private Ed25519 identity", Example: "roger --config ./roger.json identity init", Args: cobra.NoArgs, ValidArgsFunction: cobra.NoFileCompletions}
	init.RunE = func(_ *cobra.Command, _ []string) error {
		c, _, err := e.load(false)
		if err != nil {
			return err
		}
		return identity(c, e.out)
	}
	identityGroup.AddCommand(init)
	root.AddCommand(identityGroup)
}

func (e *commandEnvironment) addSSH(root *cobra.Command) {
	var hostsJSON bool
	hosts := &cobra.Command{Use: "hosts", Short: "List available hosts and vault entries", Example: "roger hosts", Args: cobra.NoArgs, GroupID: "ssh", ValidArgsFunction: cobra.NoFileCompletions}
	hosts.Flags().BoolVar(&hostsJSON, "json", false, "write the signed-in discovery response as JSON")
	hosts.RunE = func(cmd *cobra.Command, _ []string) error {
		c, runtime, err := e.load(true)
		if err != nil {
			return err
		}
		args := []string{"hosts"}
		if hostsJSON {
			args = append(args, "--json")
		}
		return cli.Exit(online(cmd.Context(), c, runtime, args, e.out, e.stderr))
	}
	root.AddCommand(hosts)
	var acquisition requestOptions
	acquire := acquireCommand(&acquisition)
	acquire.GroupID = "ssh"
	acquire.RunE = func(cmd *cobra.Command, args []string) error {
		config, runtime, err := e.load(true)
		if err != nil {
			return err
		}
		client, err := newBrokerClient(config)
		if err != nil {
			return err
		}
		return cli.Exit(onlineRequest(cmd.Context(), config, runtime, "acquire", args[0], acquisition, e.out, e.stderr, client))
	}
	root.AddCommand(acquire)
	var accessID string
	access := &cobra.Command{Use: "access", Short: "Check cached SSH access requests", Example: "roger access --id 00000000000000000000000000000001", Args: cobra.NoArgs, GroupID: "ssh", ValidArgsFunction: cobra.NoFileCompletions}
	access.Flags().StringVar(&accessID, "id", "", "request ID (all cached requests when omitted)")
	access.PreRunE = func(_ *cobra.Command, _ []string) error {
		if accessID != "" && !requestPattern.MatchString(accessID) {
			return errors.New("invalid --id")
		}
		return nil
	}
	access.RunE = func(cmd *cobra.Command, _ []string) error {
		config, runtime, err := e.load(true)
		if err != nil {
			return err
		}
		client, err := newBrokerClient(config)
		if err != nil {
			return err
		}
		return cli.Exit(accessStatus(cmd.Context(), config, runtime, accessID, e.out, e.stderr, client))
	}
	root.AddCommand(access)
	for _, name := range []string{"ssh", "cert"} {
		var options requestOptions
		c := requestCommand(name, &options)
		c.GroupID = "ssh"
		c.RunE = func(cmd *cobra.Command, args []string) error {
			config, runtime, err := e.load(true)
			if err != nil {
				return err
			}
			client, err := newBrokerClient(config)
			if err != nil {
				return err
			}
			return cli.Exit(onlineRequest(cmd.Context(), config, runtime, name, args[0], options, e.out, e.stderr, client))
		}
		root.AddCommand(c)
	}
}

func (e *commandEnvironment) secrets() *cobra.Command {
	secrets := cli.Group("secrets", "Discover and request private vault items")
	secrets.GroupID = "secrets"
	for _, name := range []string{"list", "exec", "discover"} {
		var options secretOptions
		var vault string
		var c *cobra.Command
		if name == "discover" {
			c = discoverCommand(&vault)
		} else {
			c = secretCommand(name, &options)
		}
		c.RunE = func(cmd *cobra.Command, _ []string) error {
			config, runtime, err := e.load(true)
			if err != nil {
				return err
			}
			client, err := newBrokerClient(config)
			if err != nil {
				return err
			}
			if name == "discover" {
				return cli.Exit(discoverCatalog(cmd.Context(), vault, e.out, e.stderr, client))
			}
			return cli.Exit(secretRequest(cmd.Context(), config, runtime, options, e.out, e.stderr, client))
		}
		secrets.AddCommand(c)
	}
	return secrets
}

func (e *commandEnvironment) aws() *cobra.Command {
	aws := cli.Group("aws", "Propose profiles and request AWS credentials")
	aws.GroupID = "aws"
	var proposal awsProposalOptions
	propose := awsProposalCommand(&proposal)
	propose.RunE = func(cmd *cobra.Command, _ []string) error {
		p, err := e.path()
		if err != nil {
			return err
		}
		return cli.Exit(awsPropose(cmd.Context(), p, proposal, e.out, e.stderr))
	}
	aws.AddCommand(propose)
	var execution awsExecOptions
	exec := awsExecCommand(&execution)
	exec.RunE = func(cmd *cobra.Command, _ []string) error {
		p, err := e.path()
		if err != nil {
			return err
		}
		return cli.Exit(awsExecRequest(cmd.Context(), p, execution, e.out, e.stderr))
	}
	aws.AddCommand(exec)
	for _, name := range []string{"submit-profile", "profile-status"} {
		flag, description, example := "file", "Submit a signed public profile proposal", "roger aws submit-profile --file proposal.json"
		if name == "profile-status" {
			flag, description, example = "id", "Read a broker proposal decision", "roger aws profile-status --id 00000000000000000000000000000001"
		}
		var value string
		c := &cobra.Command{Use: name, Short: description, Example: example, Args: cobra.NoArgs, ValidArgsFunction: cobra.NoFileCompletions}
		c.Flags().StringVar(&value, flag, "", "signed proposal "+flag)
		_ = c.MarkFlagRequired(flag)
		c.PreRunE = func(_ *cobra.Command, _ []string) error {
			if value == "" {
				return errors.New("--" + flag + " is required")
			}
			if name == "profile-status" && !requestPattern.MatchString(value) {
				return errors.New("invalid proposal ID")
			}
			return nil
		}
		c.RunE = func(cmd *cobra.Command, _ []string) error {
			p, err := e.path()
			if err != nil {
				return err
			}
			return cli.Exit(awsProposalOnline(cmd.Context(), p, name, value, e.out, e.stderr))
		}
		aws.AddCommand(c)
	}
	return aws
}
