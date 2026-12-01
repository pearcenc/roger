package pamroger

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestFailureStageIsBoundedMetadata(t *testing.T) {
	t.Parallel()
	const stage = "proof.acknowledgement"
	err := failureAt(stage)
	if got := FailureStage(err); got != stage {
		t.Fatalf("stage = %q, want %q", got, stage)
	}
	if err.Error() != errAuthentication.Error() || strings.Contains(err.Error(), stage) {
		t.Fatalf("public error disclosed diagnostic stage: %q", err)
	}
	if got := FailureStage(errors.New("untrusted dynamic text")); got != string(unknownFailureStage) {
		t.Fatalf("untyped error stage = %q, want %q", got, unknownFailureStage)
	}
	line := diagnosticLine(errors.New("untrusted dynamic text"), time.Unix(1, 2).UTC(), 42)
	if line != "1970-01-01T00:00:01.000000002Z pid=42 stage=unknown\n" ||
		strings.Contains(line, "untrusted") {
		t.Fatalf("diagnostic line disclosed dynamic text: %q", line)
	}
}
