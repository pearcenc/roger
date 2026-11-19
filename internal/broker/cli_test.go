package broker

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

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
					t.Fatalf("%d out=%s err=%s", code, &out, &stderr)
				}
				if len(path) > 0 && (path[0] == "serve" || path[0] == "config") && strings.Contains(out.String(), "--window") {
					t.Fatal("pair flag leaked")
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
	for _, args := range [][]string{{"help", "srve"}, {"phone", "help", "bad"}, {"srve"}, {"serve", "--bad"}, {"serve", "--window", "1m"}, {"pair", "--config", "missing", "--window", "0s"}, {"config", "validate", "--window", "1m"}, {"phone", "revoke", "bad", "--config", "missing"}, {"phone", "list", "--bad"}, {"serve"}} {
		var out, stderr bytes.Buffer
		if code := Run(t.Context(), args, &out, &stderr); code != 1 || out.Len() != 0 || !strings.Contains(stderr.String(), "--help") || strings.Contains(stderr.String(), "lstat") {
			t.Fatalf("%v: %d out=%s err=%s", args, code, &out, &stderr)
		}
		if args[0] == "srve" && !strings.Contains(stderr.String(), "serve") {
			t.Fatal("no suggestion")
		}
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatal("discovery changed HOME", entries, err)
	}
}
