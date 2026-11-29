package rogercli

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"

	"github.com/joshpearce/roger/internal/wire"
)

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
var requestPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type config struct {
	Label           string               `json:"label,omitempty"`
	BrokerURL       string               `json:"brokerUrl"`
	RequesterID     string               `json:"requesterId"`
	IdentityFile    string               `json:"identityFile"`
	SourceAddresses map[string][]string  `json:"sourceAddresses"`
	KnownHostsFile  string               `json:"knownHostsFile"`
	SSHTargets      map[string]sshTarget `json:"sshTargets,omitempty"`
}

type sshTarget struct {
	Address          string   `json:"address"`
	Port             int      `json:"port"`
	Account          string   `json:"account,omitempty"`
	SourceAddresses  []string `json:"sourceAddresses,omitempty"`
	SourcePreserving bool     `json:"sourcePreserving,omitempty"`
}

var addressPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

func (target sshTarget) validate() error {
	if !addressPattern.MatchString(target.Address) || target.Port < 1 || target.Port > 65535 {
		return errors.New("invalid SSH target address or port")
	}
	if target.Account != "" {
		if _, err := wire.ParseAccount(target.Account); err != nil {
			return errors.New("invalid SSH target account")
		}
	}
	if target.SourceAddresses != nil {
		if _, err := canonicalSources(target.SourceAddresses); err != nil {
			return errors.New("invalid SSH target source addresses")
		}
	}
	return nil
}

func loadConfig(path string) (config, error) {
	var c config
	data, err := readFile(path, true)
	if err != nil {
		if os.IsNotExist(err) {
			return c, fmt.Errorf("missing config %s: run roger register --broker URL --name NAME or use --config FILE: %w", path, err)
		}
		return c, err
	}
	if err = decode(data, &c); err != nil {
		return c, err
	}
	if !idPattern.MatchString(c.RequesterID) {
		return c, errors.New("invalid requesterId")
	}
	if c.IdentityFile, err = expand(c.IdentityFile); err != nil {
		return c, err
	}
	if c.KnownHostsFile == "" {
		c.KnownHostsFile = "~/.config/roger/known_hosts"
	}
	if c.KnownHostsFile, err = expand(c.KnownHostsFile); err != nil {
		return c, err
	}

	for host, sources := range c.SourceAddresses {
		if !idPattern.MatchString(host) {
			return c, errInvalid
		}
		if _, err = canonicalSources(sources); err != nil {
			return c, err
		}
	}
	for id, target := range c.SSHTargets {
		if !idPattern.MatchString(id) {
			return c, errors.New("invalid SSH target ID")
		}
		if err := target.validate(); err != nil {
			return c, err
		}
	}
	return c, nil
}

type host struct {
	ID, Address string
	Port        int
}

func canonicalSources(values []string) ([]string, error) {
	prefixes := make(map[netip.Prefix]bool)
	for _, s := range values {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() || p != p.Masked() || p.String() != s {
			return nil, errInvalid
		}
		prefixes[p] = true
	}
	sorted := make([]netip.Prefix, 0, len(prefixes))
	for p := range prefixes {
		sorted = append(sorted, p)
	}
	// Caller canonicalizes before signing; receivers never repair signed inputs.
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0; j-- {
			a, b := sorted[j-1], sorted[j]
			order := a.Addr().Compare(b.Addr())
			if order < 0 || (order == 0 && a.Bits() < b.Bits()) {
				break
			}
			sorted[j-1], sorted[j] = b, a
		}
	}
	out := make([]string, len(sorted))
	for i, p := range sorted {
		out[i] = p.String()
	}
	_, err := wire.ParseSourceAddresses(out)
	return out, err
}
