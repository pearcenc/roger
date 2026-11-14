//go:build !faultinject

package broker

import "net/http"

// Compiles away in release builds; no environment lookup or fault labels remain.
func resultFault(http.ResponseWriter, *http.Request, string) bool { return false }

func fileFault(string) {}
