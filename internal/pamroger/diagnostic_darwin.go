package pamroger

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

type failureStage string

const (
	unknownFailureStage = "unknown"
	diagnosticPath      = "/private/var/db/roger-pam/diagnostic.log"
	maxDiagnosticSize   = 1 << 20
)

type stageError struct {
	stage failureStage
}

func (e *stageError) Error() string { return errAuthentication.Error() }

func failureAt(stage failureStage) error { return &stageError{stage: stage} }

// FailureStage returns a bounded, non-sensitive diagnostic label. It never
// includes an underlying error, request identifier, certificate or user input.
func FailureStage(err error) string {
	var staged *stageError
	if errors.As(err, &staged) {
		return string(staged.stage)
	}
	return string(unknownFailureStage)
}

// WriteFailureDiagnostic makes a best-effort append to Roger's root-only
// diagnostic log. Unprivileged helper roles cannot create or write the file.
func WriteFailureDiagnostic(err error) {
	if os.Geteuid() != 0 || protectedDir(filepath.Dir(diagnosticPath)) != nil {
		return
	}
	fd, openErr := unix.Open(diagnosticPath,
		unix.O_WRONLY|unix.O_APPEND|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if openErr != nil {
		return
	}
	defer func() { _ = unix.Close(fd) }()
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return
	}
	line := diagnosticLine(err, time.Now().UTC(), os.Getpid())
	var stat unix.Stat_t
	if unix.Fstat(fd, &stat) != nil || stat.Uid != 0 || stat.Mode&unix.S_IFMT != unix.S_IFREG ||
		stat.Mode&0077 != 0 || stat.Size+int64(len(line)) > maxDiagnosticSize {
		return
	}
	written, _ := unix.Write(fd, []byte(line))
	if written != len(line) {
		return
	}
}

func diagnosticLine(err error, now time.Time, pid int) string {
	return fmt.Sprintf("%s pid=%d stage=%s\n", now.Format(time.RFC3339Nano), pid, FailureStage(err))
}
