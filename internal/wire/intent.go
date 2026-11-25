package wire

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Account is a validated SSH login name. The zero value is invalid.
type Account struct{ text string }

// ParseAccount enforces PRO-004, without repairing the input.
func ParseAccount(s string) (Account, error) {
	if !regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`).MatchString(s) {
		return Account{}, ErrInvalid
	}
	return Account{text: s}, nil
}

// String returns the validated account text.
func (a Account) String() string { return a.text }

// SourceAddresses preserves the exact canonical order required by PRO-047.
// Its zero value is invalid; overlapping networks are allowed.
type SourceAddresses struct{ joined string }

// ParseSourceAddresses rejects missing, repeated, unsorted, or noncanonical CIDRs.
func ParseSourceAddresses(values []string) (SourceAddresses, error) {
	if len(values) < 1 || len(values) > 32 {
		return SourceAddresses{}, ErrInvalid
	}
	var previous netip.Prefix
	for _, s := range values {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() || p != p.Masked() || p.String() != s {
			return SourceAddresses{}, ErrInvalid
		}
		if previous.IsValid() {
			order := p.Addr().Compare(previous.Addr())
			if order < 0 || (order == 0 && p.Bits() <= previous.Bits()) {
				return SourceAddresses{}, ErrInvalid
			}
		}
		previous = p
	}
	return SourceAddresses{joined: strings.Join(values, ",")}, nil
}

// String is the exact source-address value used in intents and certificates.
func (s SourceAddresses) String() string { return s.joined }

const (
	// DefaultCertificateDurationSeconds is the requester's default login window.
	DefaultCertificateDurationSeconds = 1200
	// MinCertificateDurationSeconds sets the minimum login window at five minutes.
	MinCertificateDurationSeconds = 300
	// MaxCertificateDurationSeconds caps a requested login window at six hours.
	MaxCertificateDurationSeconds = 21600
	// CertificateBackdateSeconds is the clock skew allowance before approval.
	CertificateBackdateSeconds = 60
)

// ValidCertificateDuration reports whether a signed login window is allowed.
func ValidCertificateDuration(seconds uint32) bool {
	return seconds >= MinCertificateDurationSeconds && seconds <= MaxCertificateDurationSeconds
}

// CertificateIntentFields is input to NewCertificateIntent, not a validated request.
// LeafKey contains the 32 raw public bytes, never private-key or OpenSSH text.
type CertificateIntentFields struct {
	RequestID       string   `json:"requestId"`
	Audience        string   `json:"audience"`
	RequesterID     string   `json:"requesterId"`
	CreatedAt       uint64   `json:"createdAt"`
	ExpiresAt       uint64   `json:"expiresAt"`
	Reason          string   `json:"reason"`
	LeafKey         []byte   `json:"leafKey"`
	HostID          string   `json:"hostId"`
	Account         string   `json:"account"`
	SourceAddresses []string `json:"sourceAddresses"`
	DurationSeconds uint32   `json:"durationSeconds"`
}

// CertificateIntent holds validated canonical signing bytes. Enrollment, clock
// skew, host kind and authorization must still be checked by the caller.
type CertificateIntent struct{ message []byte }

// NewCertificateIntent validates all fields before encoding PRO-024. It never
// sorts or normalizes signed values and does not sign an arbitrary domain tag.
func NewCertificateIntent(f CertificateIntentFields) (*CertificateIntent, error) {
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(f.RequestID) || !identifier(f.RequesterID) || !identifier(f.HostID) || !audience(f.Audience) {
		return nil, ErrInvalid
	}
	if f.ExpiresAt < f.CreatedAt || f.ExpiresAt-f.CreatedAt < 30 || f.ExpiresAt-f.CreatedAt > 300 || !reason(f.Reason) || len(f.LeafKey) != 32 || !ValidCertificateDuration(f.DurationSeconds) {
		return nil, ErrInvalid
	}
	account, err := ParseAccount(f.Account)
	if err != nil {
		return nil, err
	}
	sources, err := ParseSourceAddresses(f.SourceAddresses)
	if err != nil {
		return nil, err
	}
	var key Encoder
	if err := key.String([]byte("ssh-ed25519")); err != nil {
		return nil, err
	}
	if err := key.String(f.LeafKey); err != nil {
		return nil, err
	}
	var e Encoder
	for _, s := range []string{"roger.request-intent.v2", f.RequestID, f.Audience, f.RequesterID} {
		if err := e.String([]byte(s)); err != nil {
			return nil, err
		}
	}
	e.Uint64(f.CreatedAt)
	e.Uint64(f.ExpiresAt)
	for _, v := range [][]byte{[]byte(f.Reason), key.Bytes(), []byte(f.HostID), []byte(account.String()), []byte(sources.String())} {
		if err := e.String(v); err != nil {
			return nil, err
		}
	}
	e.Uint32(f.DurationSeconds)
	return &CertificateIntent{message: e.Bytes()}, nil
}

// Message returns a copy of the bytes the requester signs and the phone rebuilds.
func (i *CertificateIntent) Message() []byte { return append([]byte(nil), i.message...) }
func identifier(s string) bool {
	return regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`).MatchString(s)
}
func reason(s string) bool {
	if !utf8.ValidString(s) || len(s) > 256 {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}
func audience(s string) bool {
	if s == "offline" {
		return true
	}
	// Check the origin without rewriting the exact bytes covered by the signature.
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#") {
		return false
	}
	return u.String() == s
}
