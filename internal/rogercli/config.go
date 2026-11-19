package rogercli

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/wire"
)

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
var requestPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type config struct {
	Label           string              `json:"label,omitempty"`
	EnrollmentCA    string              `json:"enrollmentCA,omitempty"`
	BrokerURL       string              `json:"brokerUrl"`
	RequesterID     string              `json:"requesterId"`
	IdentityFile    string              `json:"identityFile"`
	SourceAddresses map[string][]string `json:"sourceAddresses"`
	KnownHostsFile  string              `json:"knownHostsFile"`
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
	return c, nil
}

type host = api.Host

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
