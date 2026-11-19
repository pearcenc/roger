package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestErrorAndExitConventions(t *testing.T) {
	for _, tc := range []struct {
		args       []string
		code       int
		diagnostic string
	}{
		{[]string{"srve"}, 1, "serve"}, {[]string{"serv"}, 1, "serve"},
		{[]string{"serve", "--bad"}, 1, "roger-broker serve --help"},
		{[]string{"serve"}, 37, ""},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var out, stderr bytes.Buffer
			root := Root("roger-broker", "test", &out, &stderr)
			root.AddCommand(&cobra.Command{Use: "serve", RunE: func(_ *cobra.Command, _ []string) error { return Exit(37) }})
			if code := Execute(t.Context(), root, tc.args); code != tc.code {
				t.Fatalf("code=%d stderr=%s", code, &stderr)
			}
			if out.Len() != 0 {
				t.Fatal("error wrote stdout")
			}
			if tc.diagnostic == "" {
				if stderr.Len() != 0 {
					t.Fatal(&stderr)
				}
				return
			}
			if !strings.Contains(stderr.String(), tc.diagnostic) || len(strings.Split(strings.TrimSpace(stderr.String()), "\n")) != 2 {
				t.Fatal(&stderr)
			}
		})
	}
}

func TestWriterFailures(t *testing.T) {
	if Execute(t.Context(), Root("roger", "test", brokenWriter{}, brokenWriter{}), []string{"--version"}) != 1 {
		t.Fatal("version write failure lost")
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestDiscoveryAndCompletion(t *testing.T) {
	for _, args := range [][]string{{"--version"}, {"help"}, {"completion", "bash"}, {"completion", "zsh"}, {"completion", "fish"}, {"completion", "help", "bash"}} {
		var out, stderr bytes.Buffer
		root := Root("roger", "test", &out, &stderr)
		if Execute(t.Context(), root, args) != 0 || out.Len() == 0 || stderr.Len() != 0 {
			t.Fatalf("%v out=%s err=%s", args, &out, &stderr)
		}
		if args[0] == "--version" && out.String() != "roger "+root.Version+"\n" {
			t.Fatal("version format changed", &out)
		}
	}
}
