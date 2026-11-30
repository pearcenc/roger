// Package sshcert parses and verifies Roger's fixed OpenSSH certificate profiles.
// It is shared by the broker and requester.
package sshcert

import (
	"bytes"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"math/big"
	"net/netip"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ErrInvalid is deliberately independent of any supplied key, option or body.
var ErrInvalid = errors.New("invalid Roger certificate")

var sshKeyID = regexp.MustCompile(`^roger:[0-9a-f]{32}$`)
var sudoKeyID = regexp.MustCompile(`^roger:sudo-auth:[0-9a-f]{32}:[0-9a-f]{64}$`)
var sudoPrincipal = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}:sudo-auth:[a-z_][a-z0-9_-]{0,31}$`)

type certificateWire struct {
	Algorithm   string
	Nonce       []byte
	Leaf        []byte
	Serial      uint64
	Type        uint32
	KeyID       string
	Principals  []byte
	ValidAfter  uint64
	ValidBefore uint64
	Critical    []byte
	Extensions  []byte
	Reserved    []byte
	CA          []byte
	Signature   []byte
}
type optionWire struct {
	Name string
	Data []byte
}

// Parse verifies the signature over the original bytes after imposing the
// stricter v1 shape. It does not check present time, enrollment or host trust.
func Parse(blob []byte) (*ssh.Certificate, error) {
	return parse(blob, false)
}

func parse(blob []byte, sudo bool) (*ssh.Certificate, error) {
	if len(blob) > 4096 {
		return nil, ErrInvalid
	}
	var raw certificateWire
	if ssh.Unmarshal(blob, &raw) != nil || raw.Algorithm != ssh.CertAlgoED25519v01 || len(raw.Nonce) != 32 || len(raw.Leaf) != 32 || raw.Serial == 0 || raw.Type != ssh.UserCert || raw.ValidAfter >= raw.ValidBefore || len(raw.Reserved) != 0 {
		return nil, ErrInvalid
	}
	var principal struct{ Value string }
	if ssh.Unmarshal(raw.Principals, &principal) != nil || len(principal.Value) < 1 || len(principal.Value) > 255 {
		return nil, ErrInvalid
	}
	for _, c := range []byte(principal.Value) {
		if c < 0x21 || c > 0x7e || c == ',' {
			return nil, ErrInvalid
		}
	}
	var critical optionWire
	if ssh.Unmarshal(raw.Critical, &critical) != nil || critical.Name != "source-address" {
		return nil, ErrInvalid
	}
	var source struct{ Value string }
	if ssh.Unmarshal(critical.Data, &source) != nil || !validProfile(raw, principal.Value, source.Value, sudo) {
		return nil, ErrInvalid
	}
	ca, err := ssh.ParsePublicKey(raw.CA)
	if err != nil || ca.Type() != ssh.KeyAlgoECDSA256 || !bytes.Equal(ca.Marshal(), raw.CA) {
		return nil, ErrInvalid
	}
	var signature struct {
		Algorithm string
		Blob      []byte
	}
	if ssh.Unmarshal(raw.Signature, &signature) != nil || signature.Algorithm != ssh.KeyAlgoECDSA256 {
		return nil, ErrInvalid
	}
	var components struct{ R, S []byte }
	if ssh.Unmarshal(signature.Blob, &components) != nil || !scalar(components.R) || !scalar(components.S) {
		return nil, ErrInvalid
	}
	key, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, ErrInvalid
	}
	certificate, ok := key.(*ssh.Certificate)
	if !ok {
		return nil, ErrInvalid
	}
	// The final SSH string is excluded in its entirety, including its length.
	prefix := blob[:len(blob)-4-len(raw.Signature)]
	if ca.Verify(prefix, certificate.Signature) != nil {
		return nil, ErrInvalid
	}
	return certificate, nil
}

// ParseText accepts one bounded OpenSSH public certificate line and ignores an
// optional comment. It never accepts private-key text or multiple lines.
func ParseText(text string) (*ssh.Certificate, error) {
	return parseText(text, false)
}

// ParseSudoText verifies the fixed sudo-auth certificate profile over the
// original bytes. Callers still check the intended host, trusted CA and time.
func ParseSudoText(text string) (*ssh.Certificate, error) {
	return parseText(text, true)
}

func parseText(text string, sudo bool) (*ssh.Certificate, error) {
	if len(text) > 8192 {
		return nil, ErrInvalid
	}
	line := strings.TrimSuffix(strings.TrimSuffix(text, "\n"), "\r")
	for _, b := range []byte(line) {
		if b < 32 || b == 127 {
			return nil, ErrInvalid
		}
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 || parts[0] != ssh.CertAlgoED25519v01 || len(parts[1]) > 5464 {
		return nil, ErrInvalid
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(parts[1])
	if err != nil || base64.StdEncoding.EncodeToString(blob) != parts[1] {
		return nil, ErrInvalid
	}
	return parse(blob, sudo)
}

func validProfile(raw certificateWire, principal, source string, sudo bool) bool {
	if sudo {
		return sudoKeyID.MatchString(raw.KeyID) && sudoPrincipal.MatchString(principal) &&
			source == "127.0.0.1/32" && len(raw.Extensions) == 0 &&
			raw.ValidBefore-raw.ValidAfter <= 450 // Request lifetime, creation skew and backdating.
	}
	var extension optionWire
	return sshKeyID.MatchString(raw.KeyID) && !sudoPrincipal.MatchString(principal) && canonicalSources(source) &&
		ssh.Unmarshal(raw.Extensions, &extension) == nil && extension.Name == "permit-pty" && len(extension.Data) == 0
}

func scalar(body []byte) bool {
	if len(body) == 0 || len(body) > 33 || body[0]&0x80 != 0 || (body[0] == 0 && (len(body) == 1 || body[1]&0x80 == 0)) {
		return false
	}
	value := new(big.Int).SetBytes(body)
	return value.Sign() > 0 && value.Cmp(elliptic.P256().Params().N) < 0
}

// This independent parser deliberately does not depend on the intent codec;
// certificate interoperability must catch disagreements between implementations.
func canonicalSources(text string) bool {
	sources := strings.Split(text, ",")
	if len(sources) < 1 || len(sources) > 32 {
		return false
	}
	var previous netip.Prefix
	for _, text := range sources {
		p, err := netip.ParsePrefix(text)
		if err != nil || !p.Addr().Is4() || p != p.Masked() || p.String() != text {
			return false
		}
		if previous.IsValid() {
			order := p.Addr().Compare(previous.Addr())
			if order < 0 || (order == 0 && p.Bits() <= previous.Bits()) {
				return false
			}
		}
		previous = p
	}
	return true
}
