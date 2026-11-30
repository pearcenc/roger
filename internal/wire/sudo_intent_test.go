package wire

import (
	"bytes"
	"strings"
	"testing"
)

func TestSudoIntentVector(t *testing.T) {
	t.Parallel()
	fields := SudoIntentFields{
		RequestID: strings.Repeat("a", 32), Audience: "https://broker.test", RequesterID: "test-agent",
		CreatedAt: 1000, ExpiresAt: 1300, HostID: "test-host", Invoker: "agent",
		Terminal: "/dev/ttys001", CallbackAccount: "_roger_callback", LeafKey: bytes.Repeat([]byte{7}, 32),
	}
	intent, err := NewSudoIntent(fields)
	if err != nil {
		t.Fatal(err)
	}
	if want := "roger:sudo-auth:" + fields.RequestID + ":7c233e771c7683ebcc0e7e6ddccfbe27562e40e1a7822f0db11ffa49828221b3"; intent.KeyID() != want {
		t.Fatalf("key ID %q, want %q", intent.KeyID(), want)
	}
	fields.Terminal = ""
	headless, err := NewSudoIntent(fields)
	if err != nil || headless.KeyID() == intent.KeyID() {
		t.Fatal("absent terminal must have its own signed context")
	}
	fields.Terminal = "/dev/tty\n"
	if _, err := NewSudoIntent(fields); err == nil {
		t.Fatal("terminal with control character accepted")
	}
}
