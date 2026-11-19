// Package cli defines the shared, state-free command-line conventions.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/joshpearce/roger/internal/version"
	"github.com/spf13/cobra"
)

type exitStatus int

func (e exitStatus) Error() string { return "command failed" }

// Exit preserves handler and child-process statuses without printing twice.
func Exit(code int) error {
	if code == 0 {
		return nil
	}
	return exitStatus(code)
}

// Group creates a help-only command level. Unknown arguments never run work.
func Group(use, description string) *cobra.Command {
	c := &cobra.Command{Use: use, Short: description, SuggestionsMinimumDistance: 2}
	c.Args = func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return nil
		}
		return unknownCommand(cmd, args[0])
	}
	c.RunE = func(_ *cobra.Command, _ []string) error { return errors.New("supply a subcommand") }
	c.ValidArgsFunction = cobra.NoFileCompletions
	return c
}

func unknownCommand(cmd *cobra.Command, name string) error {
	message := fmt.Sprintf("unknown command %q for %q", name, cmd.CommandPath())
	suggestions := cmd.SuggestionsFor(name)
	if len(suggestions) > 0 {
		message += "; did you mean " + strings.Join(suggestions, ", ") + "?"
	}
	return errors.New(message)
}

// Root constructs a root without touching configuration or process state.
func Root(name, description string, out, stderr io.Writer) *cobra.Command {
	c := Group(name, description)
	c.SilenceErrors, c.SilenceUsage = true, true
	c.Version = version.String()
	c.SetVersionTemplate("{{.Name}} {{.Version}}\n")
	c.SetOut(out)
	c.SetErr(stderr)
	c.CompletionOptions.DisableDefaultCmd = true
	completion := Group("completion", "Generate shell completion without reading configuration")
	completion.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
	for _, shell := range []string{"bash", "zsh", "fish"} {
		child := &cobra.Command{Use: shell, Short: "Generate " + shell + " completion", Example: name + " completion " + shell, Args: cobra.NoArgs, ValidArgsFunction: cobra.NoFileCompletions}
		child.RunE = func(cmd *cobra.Command, _ []string) error {
			switch shell {
			case "bash":
				return c.GenBashCompletionV2(cmd.OutOrStdout(), true)
			case "zsh":
				return c.GenZshCompletion(cmd.OutOrStdout())
			default:
				return c.GenFishCompletion(cmd.OutOrStdout(), true)
			}
		}
		completion.AddCommand(child)
	}
	c.AddCommand(completion)
	return c
}

// installHelp makes help paths strict: Cobra's default unknown help topic prints
// usage to stdout and succeeds. Help must obey the same error contract as flags.
func installHelp(parent *cobra.Command) {
	children := parent.Commands()
	if len(children) == 0 {
		return
	}
	for _, child := range children {
		if child.Name() != "help" {
			installHelp(child)
		}
	}
	help := &cobra.Command{Use: "help [COMMAND]", Short: "Show help for a command", Example: parent.CommandPath() + " help", ValidArgsFunction: cobra.NoFileCompletions}
	help.RunE = func(_ *cobra.Command, args []string) error {
		target := parent
		for _, name := range args {
			var next *cobra.Command
			for _, child := range target.Commands() {
				if child.Name() == name {
					next = child
					break
				}
			}
			if next == nil {
				return unknownCommand(target, name)
			}
			target = next
		}
		target.InitDefaultHelpFlag()
		return target.Help()
	}
	if len(parent.Groups()) > 0 {
		help.GroupID = parent.Groups()[len(parent.Groups())-1].ID
	}
	parent.SetHelpCommand(help)
	parent.AddCommand(help)
}

// Execute reports one diagnostic and a command-specific help pointer for usage.
func Execute(ctx context.Context, root *cobra.Command, args []string) int {
	installHelp(root)
	root.SetArgs(args)
	cmd, err := root.ExecuteContextC(ctx)
	if err == nil {
		return 0
	}
	var status exitStatus
	if errors.As(err, &status) {
		return int(status)
	}
	if cmd == nil {
		cmd = root
	}
	// Cobra suggestions contain newlines; keep the diagnostic on one line.
	message := strings.Join(strings.Fields(err.Error()), " ")
	_, _ = fmt.Fprintf(root.ErrOrStderr(), "%s: %s\nRun '%s --help' for usage.\n", root.Name(), message, cmd.CommandPath())
	return 1
}
