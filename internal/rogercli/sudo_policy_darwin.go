package rogercli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Use static Defaults only when the host uses the local sudoers policy.
func localSudoersPolicy() bool {
	for _, path := range []string{"/private/etc/sudo.conf", "/private/etc/nsswitch.conf"} {
		body, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false
		}
		for line := range strings.SplitSeq(string(body), "\n") {
			text, _, _ := strings.Cut(line, "#")
			f := strings.Fields(text)
			if len(f) == 0 {
				continue
			}
			switch strings.ToLower(f[0]) {
			case "plugin":
				if len(f) != 3 || filepath.Base(f[2]) != "sudoers.so" {
					return false
				}
			case "sudoers:":
				if len(f) != 2 || f[1] != "files" {
					return false
				}
			}
		}
	}
	return true
}

// Only derive defaults for syntax we can resolve without invoking sudo. Complex
// bindings, continuations and unavailable includes require operator inspection.
type sudoDefaults map[string]string

func (s sudoDefaults) read(path, account string, depth int) error {
	if depth > 16 {
		return errors.New("sudoers nesting limit")
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasSuffix(line, "\\") {
			return errors.New("continued sudoers rule")
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "@include", "#include", "@includedir", "#includedir":
			if len(fields) != 2 || strings.ContainsAny(fields[1], "%\\\"") {
				return errors.New("unsupported sudoers include")
			}
			target := fields[1]
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(path), target)
			}
			if strings.HasSuffix(fields[0], "dir") {
				entries, err := os.ReadDir(target)
				if err != nil {
					return err
				}
				for _, entry := range entries {
					if strings.Contains(entry.Name(), ".") || strings.HasSuffix(entry.Name(), "~") || entry.IsDir() {
						continue
					}
					if err := s.read(filepath.Join(target, entry.Name()), account, depth+1); err != nil {
						return err
					}
				}
			} else if err := s.read(target, account, depth+1); err != nil {
				return err
			}
			continue
		}
		if !strings.HasPrefix(line, "Defaults") {
			continue
		}
		if !strings.Contains(line, "pam_service") && !strings.Contains(line, "pam_login_service") && !strings.Contains(line, "pam_askpass_service") && !strings.Contains(line, "noninteractive_auth") && !strings.Contains(line, "pam_ruser") {
			continue
		}
		if fields[0] != "Defaults" {
			name, ok := strings.CutPrefix(fields[0], "Defaults:")
			if !ok || !simpleSudoUser(name) {
				return errors.New("complex sudoers binding")
			}
			if name != account {
				continue
			}
		}
		settings, _, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, fields[0])), "#")
		if strings.ContainsAny(settings, "\"'\\") {
			return errors.New("quoted or escaped sudoers defaults")
		}
		for opt := range strings.SplitSeq(settings, ",") {
			key, val, assigned := strings.Cut(strings.TrimSpace(opt), "=")
			key = strings.TrimSpace(key)
			if !assigned {
				val = "enabled"
				if strings.HasPrefix(key, "!") {
					key = key[1:]
					val = "disabled"
				}
			}
			s[key] = strings.Trim(strings.TrimSpace(val), "\"")
		}
	}
	return nil
}
func simpleSudoUser(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
func observeSudoDefaults(r *sudoReport, path string) {
	defaults := sudoDefaults{"pam_service": "sudo", "noninteractive_auth": "disabled"}
	if err := defaults.read(path, r.Account, 0); err != nil {
		r.check("sudoers", "unknown", "Have an administrator inspect effective user Defaults and all included rules.")
		return
	}
	r.Route = defaults["pam_service"]
	r.Noninteractive = defaults["noninteractive_auth"]
	if r.Route != "roger-sudo" {
		r.check("sudoers", "observed", "Normal sudo selects a different PAM service.")
		return
	}
	if defaults["pam_ruser"] != "enabled" || defaults["pam_login_service"] != "roger-sudo" || defaults["pam_askpass_service"] != "roger-sudo" {
		r.check("sudoers", "problem", "Check pam_ruser, pam_login_service and pam_askpass_service for the Roger account.")
		return
	}
	r.check("sudoers", "observed", "Local user Defaults route sudo authentication to roger-sudo; command authorization is separate.")
}
