//go:build !darwin

package rogercli

import "context"

func inspectSudo(context.Context, bool) sudoReport {
	return sudoReport{State: "unsupported", Route: "unknown", Noninteractive: "unknown", Checks: []sudoCheck{}}
}
