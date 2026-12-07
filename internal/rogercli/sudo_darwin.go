package rogercli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/macho"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/pamroger"
	"github.com/joshpearce/roger/internal/requester"
	"golang.org/x/crypto/ssh"
)

const sudoConfig = "/private/etc/roger-pam/config.json"

func (r *sudoReport) check(name, state, detail string) {
	r.Checks = append(r.Checks, sudoCheck{name, state, detail})
}

func commandOutput(ctx context.Context, path string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}
func inspectSudo(ctx context.Context, doctor bool) sudoReport {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	r := sudoReport{State: "unknown", Route: "unknown", Noninteractive: "unknown", Checks: []sudoCheck{}}
	name, err := commandOutput(ctx, "/usr/bin/id", "-un")
	if err != nil {
		r.check("account", "unknown", "Cannot determine the invoking account.")
		return r
	}
	r.Account = name
	localPolicy := localSudoersPolicy()
	if localPolicy {
		observeSudoDefaults(&r, "/private/etc/sudoers")
	} else {
		r.check("sudoers", "unknown", "Ask an administrator to inspect the installed policy plugin and sources.")
	}
	data, err := readFile(sudoConfig, false)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist) && r.Route == "roger-sudo":
			r.State = "misconfigured"
			r.check("configuration", "problem", "Install the host's Roger PAM configuration.")
		case errors.Is(err, os.ErrNotExist) && r.Route != "unknown":
			r.State = "ordinary"
		default:
			r.check("configuration", "unknown", "Have an administrator inspect "+sudoConfig)
		}
		return r
	}
	c, configErr := pamroger.ParseSettings(data)
	if len(data) > 8192 || !protectedSudoPath(sudoConfig, false) || configErr != nil {
		r.State = "misconfigured"
		r.check("configuration", "problem", "Inspect the root-owned PAM configuration and public enrollment settings.")
		return r
	}
	r.Agent = c.Agent
	r.Port = c.SSHPort
	r.Timeout = c.TimeoutSeconds
	classifySudoAccount(&r)
	if doctor && name != c.Agent {
		agent := sudoReport{Account: c.Agent, Route: "unknown", Noninteractive: "unknown"}
		if localPolicy {
			observeSudoDefaults(&agent, "/private/etc/sudoers")
		}
		r.check("configured account sudoers", "observed", fmt.Sprintf("account %s, PAM route %s, noninteractive auth %s", c.Agent, agent.Route, agent.Noninteractive))
		for _, check := range agent.Checks {
			r.check("configured account "+check.Name, check.Status, check.Detail)
		}
	}
	if name != c.Agent && !doctor {
		return r
	}
	helper := observePam(ctx, &r)
	if doctor {
		requesterUID := observeServiceAccount(ctx, &r, c.RequesterUser, false, helper)
		callbackUID := observeServiceAccount(ctx, &r, c.CallbackAccount, true, helper)
		if requesterUID != "" && requesterUID == callbackUID {
			r.check("service accounts", "problem", "Requester and callback share a UID.")
		}
		observeListener(ctx, &r, c, helper)
		observeEnrollment(ctx, &r, c, requesterUID)
	}
	if r.Account == r.Agent {
		for _, check := range r.Checks {
			if check.Status == "problem" {
				r.State = "misconfigured"
				break
			}
		}
	}
	return r
}
func classifySudoAccount(r *sudoReport) {
	matches := r.Account == r.Agent
	r.ConfiguredForAccount = &matches
	if r.Route == "unknown" {
		r.State = "unknown"
		return
	}
	if r.Account != r.Agent {
		if r.Route == "roger-sudo" {
			r.State = "misconfigured"
			r.check("routing", "problem", "PAM selects Roger for an account different from the configured agent.")
		} else {
			r.State = "ordinary"
		}
	} else {
		r.State = "configured"
		if r.Route != "roger-sudo" {
			r.State = "misconfigured"
			r.check("routing", "problem", "The configured agent's normal sudo service does not select Roger.")
		}
	}
}
func protectedSudoPath(path string, executable bool) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	for p := path; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			return false
		}
		st := info.Sys().(*syscall.Stat_t)
		if st.Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return false
		}
		if p == path {
			if !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || executable && info.Mode().Perm()&0100 == 0 {
				return false
			}
		} else if !info.IsDir() {
			return false
		}
		if p == "/" {
			return true
		}
	}
}
func pamModulePath(data []byte) string {
	var path string
	for line := range strings.SplitSeq(string(data), "\n") {
		text, _, _ := strings.Cut(line, "#")
		f := strings.Fields(text)
		if len(f) == 0 || f[0] != "auth" {
			continue
		}
		if path != "" || len(f) != 3 || f[1] != "required" || filepath.Base(f[2]) != "pam_roger.so" || !filepath.IsAbs(f[2]) {
			return ""
		}
		path = f[2]
	}
	return path
}
func observePam(ctx context.Context, r *sudoReport) string {
	// /etc/pam.d may be a managed symlink into the Nix store.
	data, err := os.ReadFile("/private/etc/pam.d/roger-sudo")
	if err != nil {
		r.check("pam", fileObservation(err), "Inspect /etc/pam.d/roger-sudo for the sole required Roger auth module.")
		return ""
	}
	module := pamModulePath(data)
	if module == "" {
		r.check("pam", "problem", "Check for missing Roger module or extra auth entries.")
		return ""
	}
	helper := filepath.Join(filepath.Dir(module), "roger-pam")
	for _, path := range []string{module, helper} {
		if _, err := os.Lstat(path); err != nil {
			r.check("bundle", fileObservation(err), "Inspect installed module and helper at "+path)
			return helper
		}
	}
	if !protectedSudoPath(module, true) || !protectedSudoPath(helper, true) {
		r.check("bundle", "problem", "Check the module, helper and ancestors for root ownership, mode, and symlinks.")
		return helper
	}
	paths := []string{"-lde", module, helper}
	for dir := filepath.Dir(module); ; dir = filepath.Dir(dir) {
		paths = append(paths, dir)
		if dir == "/" {
			break
		}
	}
	acl, err := commandOutput(ctx, "/bin/ls", paths...)
	if err != nil {
		r.check("bundle ACL", "unknown", "Have an administrator inspect extended ACLs on the complete bundle path.")
	} else {
		state := "observed"
		for l := range strings.SplitSeq(acl, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "0:") {
				state = "problem"
				break
			}
		}
		r.check("bundle ACL", state, "The PAM bundle requires an empty extended ACL on every component.")
	}
	state := checkBundlePair(module, helper)
	r.check("bundle", state, helper+" (sibling helper and embedded SHA-256)")
	return helper
}
func fileObservation(err error) string {
	if errors.Is(err, os.ErrNotExist) {
		return "problem"
	}
	return "unknown"
}
func checkBundlePair(module, helper string) string {
	m, err := macho.Open(module)
	if err != nil {
		return "unknown"
	}
	defer m.Close()
	sec := m.Section("__cstring")
	if sec == nil || sec.Size > 8<<20 {
		return "unknown"
	}
	contents, err := sec.Data()
	if err != nil {
		return "unknown"
	}
	f, err := os.Open(helper)
	if err != nil {
		return fileObservation(err)
	}
	defer f.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, f); err != nil {
		return "unknown"
	}
	return compareBundleDigest(contents, hex.EncodeToString(hash.Sum(nil)))
}
func compareBundleDigest(constants []byte, digest string) string {
	var found string
	for v := range bytes.SplitSeq(constants, []byte{0}) {
		if len(v) != 64 {
			continue
		}
		if _, err := hex.DecodeString(string(v)); err != nil {
			continue
		}
		if found != "" {
			return "unknown"
		}
		found = string(v)
	}
	if found == "" {
		return "unknown"
	}
	if found != digest {
		return "problem"
	}
	return "observed"
}
func observeServiceAccount(ctx context.Context, r *sudoReport, name string, callback bool, helper string) string {
	output, err := commandOutput(ctx, "/usr/bin/dscl", ".", "-read", "/Users/"+name, "UniqueID", "PrimaryGroupID", "UserShell")
	if err != nil {
		r.check(name, "unknown", "Check account existence, UID, GID and shell with Directory Services.")
		return ""
	}
	props := map[string]string{}
	for line := range strings.SplitSeq(output, "\n") {
		k, v, _ := strings.Cut(line, ": ")
		props[k] = v
	}
	uid := props["UniqueID"]
	shell := props["UserShell"]
	state := "observed"
	if _, err := strconv.ParseUint(uid, 10, 32); err != nil || uid == "0" {
		state = "problem"
	}
	if callback && state == "observed" {
		state = callbackShellState(shell, helper)
	}
	r.check(name, state, fmt.Sprintf("UID %s, GID %s, shell %s", uid, props["PrimaryGroupID"], shell))
	return uid
}
func callbackShellState(shell, helper string) string {
	switch shell {
	case "/usr/bin/false", "/bin/false", "/usr/sbin/nologin", "/sbin/nologin", "":
		return "problem"
	case "/bin/sh", "/bin/bash", "/bin/zsh":
		return "observed"
	}
	if helper == "" {
		return "unknown"
	}
	data, err := readFile(shell, false)
	if err != nil {
		return fileObservation(err)
	}
	if !protectedSudoPath(shell, true) {
		return "problem"
	}
	return callbackShellContents(shell, helper, data)
}

func callbackShellContents(shell, helper string, data []byte) string {
	if shell == filepath.Join(filepath.Dir(helper), "roger-callback-shell") && pamroger.IsPackagedCallbackShell(data) {
		return "observed"
	}
	var lines []string
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	if bytes.HasPrefix(data, []byte("#!/bin/sh\n")) && len(lines) == 1 && lines[0] == "exec '"+helper+"' callback" {
		return "observed"
	}
	return "unknown"
}

func observeListener(ctx context.Context, r *sudoReport, c pamroger.Settings, helper string) {
	const service = "system/com.pearcenc.roger-sudo-sshd"
	output, err := commandOutput(ctx, "/bin/launchctl", "print", service)
	configPath := ""
	if err != nil {
		state := "unknown"
		var exit *exec.ExitError
		if errors.As(err, &exit) && bytes.Contains(exit.Stderr, []byte("Could not find service")) {
			state = "problem"
		}
		r.check("launchd", state, "Inspect launchctl print "+service+" as an administrator.")
	} else {
		configPath = listenerConfigPath(output)
		if strings.Contains(output, "state = running") {
			r.check("launchd", "observed", "Service reports running.")
		} else {
			r.check("launchd", "problem", "Service is loaded but does not report running.")
		}
	}
	dial := net.Dialer{Timeout: time.Second}
	conn, err := dial.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(c.SSHPort))))
	if err != nil {
		state := "unknown"
		if errors.Is(err, syscall.ECONNREFUSED) {
			state = "problem"
		}
		r.check("listener TCP", state, "Check the configured IPv4 loopback listener.")
	} else {
		conn.Close()
		r.check("listener TCP", "observed", "Loopback TCP accepted a connection; SSH authentication was not attempted.")
	}
	if configPath == "" {
		r.check("listener policy", "unknown", "Identify the listener config from the loaded launchd job.")
		return
	}
	output, err = commandOutput(ctx, "/usr/sbin/sshd", "-T", "-f", configPath, "-C", "user="+c.CallbackAccount+",host=localhost,addr=127.0.0.1")
	if err != nil {
		r.check("listener policy", "unknown", "Inspect sshd -T with the callback account and the installed listener config as an administrator.")
		return
	}
	r.check("listener policy", listenerPolicy(output, c, helper), "Check loopback binding, certificate trust, callback principal, forced command and SSH restrictions.")
}

// listenerConfigPath recognizes the dedicated job's executable and sshd
// arguments. Other executables or flags could change the effective policy.
func listenerConfigPath(output string) string {
	const sshd = "/usr/sbin/sshd"
	var program string
	var arguments []string
	inArguments := false
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "arguments = {":
			if inArguments || arguments != nil {
				return ""
			}
			arguments = []string{}
			inArguments = true
		case inArguments && line == "}":
			inArguments = false
		case inArguments:
			arguments = append(arguments, line)
		case strings.HasPrefix(line, "program = "):
			if program != "" {
				return ""
			}
			program = strings.TrimPrefix(line, "program = ")
		}
	}
	if program != sshd || inArguments || len(arguments) == 0 || arguments[0] != sshd {
		return ""
	}
	var path string
	for i := 1; i < len(arguments); i++ {
		switch arguments[i] {
		case "-D", "-e":
		case "-f":
			i++
			if path != "" || i == len(arguments) || !filepath.IsAbs(arguments[i]) {
				return ""
			}
			path = arguments[i]
		default:
			return ""
		}
	}
	return path
}

func listenerPolicy(output string, c pamroger.Settings, helper string) string {
	if helper == "" {
		return "unknown"
	}
	settings := map[string][]string{}
	for line := range strings.SplitSeq(output, "\n") {
		k, v, _ := strings.Cut(line, " ")
		settings[k] = append(settings[k], v)
	}
	expected := map[string]string{"addressfamily": "inet", "port": strconv.Itoa(int(c.SSHPort)), "listenaddress": "127.0.0.1:" + strconv.Itoa(int(c.SSHPort)),
		"allowusers": c.CallbackAccount, "forcecommand": helper + " callback", "passwordauthentication": "no", "kbdinteractiveauthentication": "no", "pubkeyauthentication": "yes", "authenticationmethods": "publickey",
		"pubkeyacceptedalgorithms": "ssh-ed25519-cert-v01@openssh.com", "authorizedkeysfile": "none", "authorizedkeyscommand": "none", "permitrootlogin": "no", "exposeauthinfo": "yes", "disableforwarding": "yes", "permittty": "no", "permituserrc": "no", "permituserenvironment": "no", "usepam": "no"}
	for k, v := range expected {
		if len(settings[k]) != 1 || settings[k][0] != v {
			return "problem"
		}
	}
	if len(settings["trustedusercakeys"]) != 1 || len(settings["authorizedprincipalsfile"]) != 1 {
		return "problem"
	}
	ca, err := os.ReadFile(settings["trustedusercakeys"][0])
	if err != nil {
		return fileObservation(err)
	}
	key, err := api.ParsePublicKey(string(ca))
	pin, pinErr := api.ParsePublicKey(c.PhoneCA)
	if pinErr != nil || err != nil || !bytes.Equal(key.Marshal(), pin.Marshal()) {
		return "problem"
	}
	principals, err := os.ReadFile(strings.ReplaceAll(settings["authorizedprincipalsfile"][0], "%u", c.CallbackAccount))
	if err != nil {
		return fileObservation(err)
	}
	if strings.TrimSpace(string(principals)) != c.HostID+":sudo-auth:"+c.CallbackAccount {
		return "problem"
	}
	return "observed"
}

func observeEnrollment(ctx context.Context, r *sudoReport, c pamroger.Settings, uid string) {
	client := requester.NewHTTPClient()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BrokerOrigin+"/healthz", nil)
	if err != nil {
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		state := "problem"
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			state = "unknown"
		}
		r.check("broker HTTPS", state, "HTTPS health check failed; check DNS, connectivity, and TLS trust.")
	} else {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			r.check("broker HTTPS", "observed", "Health endpoint responded.")
		} else {
			r.check("broker HTTPS", "problem", "Health endpoint returned a non-success status.")
		}
	}
	const path = "/private/etc/roger-pam/requester/identity"
	state, detail := inspectIdentity(path, uid)
	r.check("requester identity", state, detail)
	if state != "observed" {
		r.check("enrollment", "unknown", "Verify requester enrollment at the broker.")
		return
	}
	// Read the identity only as its dedicated owner (or an existing administrator)
	// and make the same signed read-only enrollment query as the requester CLI.
	owner, err := strconv.ParseUint(uid, 10, 32)
	if err != nil {
		r.check("enrollment", "unknown", "Cannot establish requester UID.")
		return
	}
	signer, err := pamroger.RequesterIdentity(uint32(owner))
	if err != nil {
		r.check("enrollment", "unknown", "An authorized administrator can verify protected identity access and broker enrollment.")
		return
	}
	observeBrokerEnrollment(ctx, r, c, client, signer)
}
func observeBrokerEnrollment(ctx context.Context, r *sudoReport, c pamroger.Settings, client *http.Client, signer ssh.Signer) {
	var enrollment api.Enrollment
	err := requester.Call(ctx, client, c.BrokerOrigin, signer, http.MethodGet, "/v2/requesters/me", nil, &enrollment)
	if err != nil {
		var be *requester.BrokerError
		if errors.As(err, &be) && (be.Status == 401 || be.Status == 403 || be.Status == 404) {
			r.check("enrollment", "problem", "Broker did not recognize or authorize the requester identity.")
		} else {
			r.check("enrollment", "unknown", "Signed enrollment lookup failed.")
		}
		return
	}
	if enrollment.V != 1 || enrollment.ID != c.RequesterID || enrollment.State != "approved" || enrollment.Fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) {
		r.check("enrollment", "problem", "Broker enrollment differs from the configured approved requester.")
		return
	}
	r.check("enrollment", "observed", "Broker reports approved enrollment for the configured requester.")
}
func inspectIdentity(path, uid string) (string, string) {
	info, err := os.Lstat(path)
	if err != nil {
		return fileObservation(err), "Check the dedicated requester identity at its installed path."
	}
	if uid == "" {
		return "unknown", "Verify requester ownership with Directory Services."
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || strconv.FormatUint(uint64(info.Sys().(*syscall.Stat_t).Uid), 10) != uid {
		return "problem", "Check identity type, owner and private permissions."
	}
	return "observed", "Regular private file owned by the dedicated requester."
}
