//go:build faultinject

package broker

import (
	"net/http"
	"os"
)

// Only fault-tagged binaries inspect ROGER_FAULT. Hooks run after durable commit
// and on either side of the event attempt, never on idempotent replay.
func resultFault(w http.ResponseWriter, r *http.Request, point string) bool {
	switch os.Getenv("ROGER_FAULT") {
	case "result-crash-" + point:
		os.Exit(86)
	case "result-drop-" + point:
		// net/http closes the connection without a response or a panic diagnostic.
		panic(http.ErrAbortHandler)
	}
	return false
}

func fileFault(point string) {
	if os.Getenv("ROGER_FAULT") == "file-crash-"+point {
		os.Exit(86)
	}
}
