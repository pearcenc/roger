package rogercli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/pamroger"
	"golang.org/x/crypto/ssh"
)

func TestSudoAccountRouting(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "sudoers")
	rule := "Defaults:agent pam_service=roger-sudo, pam_login_service=roger-sudo, pam_askpass_service=roger-sudo\nDefaults:agent pam_ruser, noninteractive_auth\n"
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "agent-policy"), rule)
	write(policy, "Defaults env_reset\n@include agent-policy\n")
	for _, tc := range []struct{ account, route, state string }{{"agent", "roger-sudo", "configured"}, {"recovery", "sudo", "ordinary"}} {
		r := sudoReport{Account: tc.account, Agent: "agent", Route: "unknown"}
		observeSudoDefaults(&r, policy)
		classifySudoAccount(&r)
		if r.State != tc.state || r.Route != tc.route {
			t.Fatalf("wrong route: %+v", r)
		}
		if tc.account == "agent" && r.Noninteractive != "enabled" {
			t.Fatal("missing noninteractive default")
		}
	}
	write(policy, rule+"Defaults:%operators !noninteractive_auth\n")
	r := sudoReport{Account: "agent", Agent: "agent", Route: "unknown"}
	observeSudoDefaults(&r, policy)
	classifySudoAccount(&r)
	if r.State != "unknown" {
		t.Fatal("unsupported matching reported as known")
	}
	if fileObservation(os.ErrPermission) != "unknown" {
		t.Fatal("unreadable evidence treated as an installation failure")
	}
}
func TestSudoBundleCallbackAndIdentity(t *testing.T) {
	helper := "/Library/Roger/v1/libexec/roger/roger-pam"
	if callbackShellState("/usr/bin/false", helper) != "problem" {
		t.Fatal("disabled callback accepted")
	}
	good := "auth required " + filepath.Dir(helper) + "/pam_roger.so\n"
	if pamModulePath([]byte(good)) == "" || pamModulePath([]byte(good+"auth sufficient pam_permit.so\n")) != "" {
		t.Fatal("unexpected PAM stack accepted")
	}
	digest := strings.Repeat("a", 64)
	constants := []byte("another constant\x00" + digest + "\x00")
	if compareBundleDigest(constants, digest) != "observed" || compareBundleDigest(constants, strings.Repeat("0", 64)) != "problem" {
		t.Fatal("incorrect helper pairing")
	}
	path := filepath.Join(t.TempDir(), "identity")
	uid := strconv.Itoa(os.Getuid())
	if state, _ := inspectIdentity(path, uid); state != "problem" {
		t.Fatal("missing identity accepted")
	}
	if err := os.WriteFile(path, []byte("private fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if state, _ := inspectIdentity(path, uid); state != "observed" {
		t.Fatal("private permissions not recognized")
	}
	if state, _ := inspectIdentity(path, ""); state != "unknown" {
		t.Fatal("unknown owner reported as valid")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if state, _ := inspectIdentity(path, uid); state != "problem" {
		t.Fatal("exposed identity accepted")
	}
}
func TestSudoPackagedCallbackShell(t *testing.T) {
	const helper = "/Library/Roger/v1/libexec/roger/roger-pam"
	script, err := os.ReadFile("../pamroger/roger-callback-shell.sh")
	if err != nil {
		t.Fatal(err)
	}
	shell := filepath.Join(filepath.Dir(helper), "roger-callback-shell")
	if state := callbackShellContents(shell, helper, script); state != "observed" {
		t.Fatalf("packaged shell in the active bundle: %s", state)
	}
	other := "/Library/Roger/v2/libexec/roger/roger-callback-shell"
	if state := callbackShellContents(other, helper, script); state != "unknown" {
		t.Fatalf("packaged shell from another bundle: %s", state)
	}
	if state := callbackShellContents(shell, helper, append(script, []byte("exec /bin/sh\n")...)); state != "unknown" {
		t.Fatalf("modified packaged shell: %s", state)
	}
	legacy := []byte("#!/bin/sh\nexec '" + helper + "' callback\n")
	if state := callbackShellContents(shell, helper, legacy); state != "observed" {
		t.Fatalf("legacy shell: %s", state)
	}
}

func TestSudoDoctorReadOnlyEnrollment(t *testing.T) {
	private, _, err := keyPEM()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	for _, approved := range []bool{false, true} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != "/v2/requesters/me" {
				t.Errorf("unexpected diagnostic operation: %s %s", r.Method, r.URL.Path)
				http.Error(w, "unexpected", 400)
				return
			}
			if !approved {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(api.Enrollment{V: 1, ID: "requester", State: "approved", Fingerprint: ssh.FingerprintSHA256(signer.PublicKey())})
		}))
		r := sudoReport{}
		observeBrokerEnrollment(t.Context(), &r, pamroger.Settings{BrokerOrigin: server.URL, RequesterID: "requester"}, server.Client(), signer)
		server.Close()
		want := "problem"
		if approved {
			want = "observed"
		}
		if len(r.Checks) != 1 || r.Checks[0].Status != want {
			t.Fatalf("wrong enrollment result: %+v", r.Checks)
		}
		var out bytes.Buffer
		if err := writeSudoReport(&out, r); err != nil || strings.Contains(out.String(), "PRIVATE KEY") {
			t.Fatal("invalid diagnostic output")
		}
	}
}

func TestSudoListenerConfigFromLaunchd(t *testing.T) {
	const current = "/private/etc/roger-pam/sshd_config"
	const legacy = "/etc/roger-sudo/sshd_config"
	job := func(args ...string) string {
		return "system/com.pearcenc.roger-sudo-sshd = {\n" +
			"\tstate = running\n\tprogram = /usr/sbin/sshd\n\targuments = {\n\t\t" +
			strings.Join(args, "\n\t\t") + "\n\t}\n}\n"
	}
	for _, test := range []struct{ name, listing, want string }{
		{"module", job("/usr/sbin/sshd", "-D", "-e", "-f", current), current},
		{"legacy", job("/usr/sbin/sshd", "-D", "-f", legacy), legacy},
		{"missing arguments", "program = /usr/sbin/sshd\n", ""},
		{"missing config", job("/usr/sbin/sshd", "-D", "-f"), ""},
		{"relative config", job("/usr/sbin/sshd", "-D", "-f", "sshd_config"), ""},
		{"duplicate config", job("/usr/sbin/sshd", "-f", current, "-f", legacy), ""},
		{"command-line override", job("/usr/sbin/sshd", "-f", current, "-o", "PermitTTY=yes"), ""},
		{"different argv0", job("/usr/bin/false", "-f", current), ""},
		{"mismatched program", strings.Replace(job("/usr/sbin/sshd", "-f", current), "program = /usr/sbin/sshd", "program = /usr/bin/false", 1), ""},
		{"missing program", strings.Replace(job("/usr/sbin/sshd", "-f", current), "\tprogram = /usr/sbin/sshd\n", "", 1), ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := listenerConfigPath(test.listing); got != test.want {
				t.Fatalf("listenerConfigPath = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSudoEffectiveListenerRestrictions(t *testing.T) {
	_, ca, err := keyPEM()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca")
	principals := filepath.Join(dir, "callback")
	if err = os.WriteFile(caPath, ssh.MarshalAuthorizedKey(ca), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(principals, []byte("mac:sudo-auth:callback\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := pamroger.Settings{SSHPort: 2224, HostID: "mac", CallbackAccount: "callback", PhoneCA: string(ssh.MarshalAuthorizedKey(ca))}
	const helper = "/Library/Roger/v1/roger-pam"
	config := "addressfamily inet\nport 2224\nlistenaddress 127.0.0.1:2224\nallowusers callback\nforcecommand " + helper + " callback\n" +
		"passwordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\nauthenticationmethods publickey\npubkeyacceptedalgorithms ssh-ed25519-cert-v01@openssh.com\n" +
		"authorizedkeysfile none\nauthorizedkeyscommand none\npermitrootlogin no\nexposeauthinfo yes\ndisableforwarding yes\npermittty no\npermituserrc no\npermituserenvironment no\nusepam no\n" +
		"trustedusercakeys " + caPath + "\nauthorizedprincipalsfile " + filepath.Join(dir, "%u")
	if state := listenerPolicy(config, c, helper); state != "observed" {
		t.Fatal("valid listener rejected", state)
	}
	for _, changed := range []string{strings.Replace(config, "127.0.0.1", "0.0.0.0", 1), strings.Replace(config, "permittty no", "permittty yes", 1), config + "\nallowusers *"} {
		if listenerPolicy(changed, c, helper) != "problem" {
			t.Fatal("listener policy error missed")
		}
	}
}
