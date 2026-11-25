package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestRequiredRequestMembersAndBinaryForm(t *testing.T) {
	t.Parallel()
	body := map[string]any{"v": 1, "requestId": strings.Repeat("a", 32), "requesterId": "agent", "createdAt": 1000, "expiresAt": 1300, "reason": "", "publicKey": fixtureKey(t, "leaf"), "hostId": "host", "account": "agent", "sourceAddresses": []string{"192.0.2.1/32"}, "durationSeconds": 1200, "intentSignature": base64.StdEncoding.EncodeToString(make([]byte, 64))}
	valid, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var request CertificateRequest
	if err = Decode(valid, &request); err != nil {
		t.Fatal(err)
	}
	for name := range body {
		copy := map[string]any{}
		for key, value := range body {
			if key != name {
				copy[key] = value
			}
		}
		encoded, err := json.Marshal(copy)
		if err != nil {
			t.Fatal(err)
		}
		if Decode(encoded, &request) == nil {
			t.Fatal("missing field accepted", name)
		}
	}
	body["intentSignature"] = make([]int, 64)
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if Decode(encoded, &request) == nil {
		t.Fatal("numeric signature array accepted")
	}
	if Decode([]byte{'{', '"', 'v', '"', ':', '1', ',', '"', 'x', '"', ':', '"', 0xff, '"', '}'}, &request) == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
}
func TestRequestAndDecisionDiagnosticsAreRedacted(t *testing.T) {
	t.Parallel()
	secret := "PRIVATE_REQUEST_TEXT"
	request := CertificateRequest{Reason: secret, IntentSignature: []byte(secret)}
	decision := Decision{DenialReason: &secret}
	state := State{DenialReason: &secret}
	if strings.Contains(fmt.Sprint(request, decision, state), secret) {
		t.Fatal("diagnostic text leaked")
	}
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	logger.Info("test", "request", request, "decision", decision, "state", state)
	if strings.Contains(output.String(), secret) {
		t.Fatal("structured log leaked")
	}
	body, err := json.Marshal(decision)
	if err != nil || !strings.Contains(string(body), secret) {
		t.Fatal("log redaction changed API serialization", err)
	}
}
