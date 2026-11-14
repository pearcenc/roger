//go:build !faultinject

package broker

import (
	"net/http/httptest"
	"testing"
)

func TestReleaseIgnoresFaultEnvironment(t *testing.T) {
	t.Setenv("ROGER_FAULT", "result-crash-before-event")
	if resultFault(httptest.NewRecorder(), httptest.NewRequest("POST", "http://local/", nil), "before-event") {
		t.Fatal("release fault active")
	}
}
