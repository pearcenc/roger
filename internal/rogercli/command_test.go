package rogercli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/joshpearce/roger/internal/cli"
	"github.com/spf13/cobra"
)

func TestCommandDiscoveryDoesNotAccessState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	var paths [][]string
	var walk func(*cobra.Command, []string)
	walk = func(c *cobra.Command, path []string) {
		paths = append(paths, path)
		for _, child := range c.Commands() {
			walk(child, append(append([]string{}, path...), child.Name()))
		}
		if len(c.Commands()) == 0 && (c.Short == "" || c.Example == "") {
			t.Fatalf("missing leaf documentation: %v", path)
		}
	}
	walk(newCommand(io.Discard, io.Discard), nil)
	for _, path := range paths {
		for _, args := range [][]string{append(append([]string{}, path...), "--help"), append(append([]string{}, path...), "-h"), append([]string{"help"}, path...)} {
			t.Run(strings.Join(args, " "), func(t *testing.T) {
				var out, stderr bytes.Buffer
				if code := Run(t.Context(), args, &out, &stderr); code != 0 || out.Len() == 0 || stderr.Len() != 0 {
					t.Fatalf("code=%d out=%s err=%s", code, &out, &stderr)
				}
			})
		}
	}
	for _, args := range [][]string{{"--version"}, {"completion"}, {"completion", "bash"}, {"completion", "zsh"}, {"completion", "fish"}} {
		var out, stderr bytes.Buffer
		if code := Run(t.Context(), args, &out, &stderr); code != 0 || out.Len() == 0 || stderr.Len() != 0 {
			t.Fatalf("%v: %d %s", args, code, &stderr)
		}
	}
	for _, args := range [][]string{{"help", "shh"}, {"aws", "help", "unknown"}, {"register", "--broker", "http://invalid.example"}, {"ssh", "host", "--reason", "bad\nreason"}, {"cert", "host", "--out", ""}, {"shh"}, {"hosts", "--bad"}, {"ssh"}, {"ssh", "host", "id"}, {"ssh", "host", "--out", "dir"}, {"hosts", "--source", "192.0.2.1/32"}, {"secrets", "discover", "--timeout", "30s"}, {"secrets", "exec", "item", "--name", "N", "--env", "BAD-NAME=x", "--", "true"}, {"aws", "profile-status", "--id", "bad"}, {"-config", "x", "hosts"}} {
		var out, stderr bytes.Buffer
		if code := Run(t.Context(), args, &out, &stderr); code != 1 || out.Len() != 0 || !strings.Contains(stderr.String(), "--help") || strings.Contains(stderr.String(), "lstat") {
			t.Fatalf("%v: %d out=%s err=%s", args, code, &out, &stderr)
		}
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatal("discovery changed HOME", entries, err)
	}
	// Explicit config paths are also untouched, including an abandoned runtime.
	runtime := filepath.Join(home, "runtime")
	if err := os.Mkdir(runtime, 0700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(runtime, strings.Repeat("a", 32))
	if err := os.Mkdir(stale, 0700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		args := append([]string{"--config", filepath.Join(home, "missing.json")}, path...)
		args = append(args, "--help")
		if Run(t.Context(), args, io.Discard, io.Discard) != 0 {
			t.Fatal(args)
		}
	}
	if _, err := os.Stat(stale); err != nil {
		t.Fatal(err)
	}
}

func TestChildArgumentsAndFlagPlacement(t *testing.T) {
	child := []string{"/bin/example", "--help", "--config", "child.json", "-la"}
	for _, args := range [][]string{
		append([]string{"--account", "agent", "host", "--source", "192.0.2.1/32", "--"}, child...),
		append([]string{"host", "--source", "192.0.2.1/32", "--account", "agent", "--"}, child...),
	} {
		var o requestOptions
		c := requestCommand("ssh", &o)
		c.RunE = func(_ *cobra.Command, _ []string) error { return nil }
		c.SetArgs(args)
		if err := c.Execute(); err != nil || !reflect.DeepEqual(o.command, child) || o.account != "agent" {
			t.Fatal(o, err)
		}
	}
	o, err := parseSecretOptions(append([]string{"exec", "--name", "Item", "--env", "TOKEN=label,with,commas", "item", "--"}, child...), io.Discard)
	if err != nil || len(o.bindings) != 1 || o.bindings[0].field != "label,with,commas" || !reflect.DeepEqual(o.command, child) {
		t.Fatal(o, err)
	}
	aws, err := parseAWSExecOptions(append([]string{"--profile-file", "profile.json", "--reason", "test", "--"}, child...), io.Discard)
	if err != nil || !reflect.DeepEqual(aws.command, child) {
		t.Fatal(aws, err)
	}
	var sources requestOptions
	c := requestCommand("ssh", &sources)
	c.SetArgs([]string{"host", "--source", "192.0.2.1/32,198.51.100.1/32"})
	c.RunE = func(_ *cobra.Command, _ []string) error { return nil }
	c.SilenceErrors = true
	c.SilenceUsage = true
	if err := c.Execute(); err == nil || len(sources.sources) != 1 {
		t.Fatal("comma source split or accepted", sources)
	}
	// Exercise the actual root: inherited flags are parsed only before --.
	var out, stderr bytes.Buffer
	root := newCommand(&out, &stderr)
	ssh, _, err := root.Find([]string{"ssh"})
	if err != nil {
		t.Fatal(err)
	}
	ssh.RunE = func(cmd *cobra.Command, args []string) error {
		value, _ := cmd.Flags().GetString("config")
		if value != "selected.json" || !reflect.DeepEqual(args[1:], child) {
			t.Fatal(value, args)
		}
		return nil
	}
	args := append([]string{"ssh", "host", "--config", "selected.json", "--"}, child...)
	if cli.Execute(t.Context(), root, args) != 0 {
		t.Fatal(&stderr)
	}
}

func TestConfigAndIdentityGuidance(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	var out, stderr bytes.Buffer
	if Run(t.Context(), []string{"hosts"}, &out, &stderr) != 1 || !strings.Contains(stderr.String(), filepath.Join(home, ".config", "roger", "roger.json")) || !strings.Contains(stderr.String(), "roger register --broker URL --name NAME") {
		t.Fatal(&stderr)
	}
	path, _ := testConfig(t)
	stderr.Reset()
	if Run(t.Context(), []string{"hosts", "--config", path}, &out, &stderr) != 1 || !strings.Contains(stderr.String(), "roger identity init") {
		t.Fatal(&stderr)
	}
}

func TestRepeatableValuesStayWhole(t *testing.T) {
	args := append(awsProfileArgs("proposal.json"), "--grant", "first,second")
	o, err := parseAWSProposalOptions(args, io.Discard)
	if err == nil || !reflect.DeepEqual(o.grants, []string{"first,second"}) {
		t.Fatal("grant comma split or accepted", o.grants, err)
	}
	secret, err := parseSecretOptions([]string{"exec", "item", "--name", "Item", "--file", "FILE=label,with,commas", "--", "true"}, io.Discard)
	if err != nil || len(secret.bindings) != 1 || secret.bindings[0].field != "label,with,commas" || !secret.bindings[0].file {
		t.Fatal(secret, err)
	}
}

func TestIdentifierCompletionDoesNotAccessState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, path := range [][]string{{"ssh", ""}, {"cert", ""}, {"secrets", "exec", ""}, {"aws", "profile-status", ""}} {
		var out, stderr bytes.Buffer
		args := append([]string{"__complete"}, path...)
		if Run(t.Context(), args, &out, &stderr) != 0 || !strings.Contains(out.String(), ":4\n") {
			t.Fatalf("%v out=%s err=%s", args, &out, &stderr)
		}
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}
