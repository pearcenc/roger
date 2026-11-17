// Package awsprofile validates public runtime profile settings and binds them to a revision.
// It performs no AWS I/O, enrollment, trust acceptance or credential handling.
package awsprofile

import (
	"crypto/sha256"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/wire"
)

// Fields is untrusted profile input. PermissionScope is descriptive, not AWS policy.
type Fields struct {
	V               int    `json:"v"`
	ProfileID       string `json:"profileId"`
	DisplayName     string `json:"displayName"`
	SSOStartURL     string `json:"ssoStartUrl"`
	SSORegion       string `json:"ssoRegion"`
	AccountID       string `json:"accountId"`
	BootstrapRole   string `json:"bootstrapRole"`
	Region          string `json:"region"`
	TrustAnchorARN  string `json:"trustAnchorArn"`
	ProfileARN      string `json:"profileArn"`
	RoleARN         string `json:"roleArn"`
	CertificateOU   string `json:"certificateOu"`
	PermissionScope string `json:"permissionScope"`
	Duration        uint32 `json:"duration"`
}

// Profile is immutable validated configuration, not locally accepted trust.
// Its zero value is invalid; construct it with Parse or New.
type Profile struct {
	fields   Fields
	revision [32]byte
}

// Parse applies the strict v1 JSON boundary before validating every setting.
func Parse(data []byte) (Profile, error) {
	var f Fields
	if err := api.DecodeV1(data, &f); err != nil {
		return Profile{}, err
	}
	return New(f)
}

// New accepts Roger's initial commercial-AWS subset without normalizing values.
func New(f Fields) (Profile, error) {
	match := func(pattern, value string) bool { return regexp.MustCompile(pattern).MatchString(value) }
	text := func(value string, maximum int) bool {
		if !utf8.ValidString(value) || strings.TrimSpace(value) == "" || len(value) > maximum {
			return false
		}
		for _, r := range value {
			if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
				return false
			}
		}
		return true
	}
	if f.V != 1 || f.Duration != 900 || !match(`^[a-z0-9][a-z0-9._-]{0,62}$`, f.ProfileID) ||
		!text(f.DisplayName, 256) || !text(f.PermissionScope, 256) || !text(f.CertificateOU, 64) ||
		!match(`^https://[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.awsapps\.com/start$`, f.SSOStartURL) ||
		!match(`^[a-z]{2,8}(-[a-z]{2,16}){1,3}-[1-9][0-9]?$`, f.SSORegion) ||
		!match(`^[a-z]{2,8}(-[a-z]{2,16}){1,3}-[1-9][0-9]?$`, f.Region) ||
		strings.HasPrefix(f.Region, "cn-") || strings.HasPrefix(f.Region, "us-gov-") ||
		strings.HasPrefix(f.SSORegion, "cn-") || strings.HasPrefix(f.SSORegion, "us-gov-") ||
		!match(`^[0-9]{12}$`, f.AccountID) || !match(`^[A-Za-z0-9+=,.@_-]{1,64}$`, f.BootstrapRole) {
		return Profile{}, api.ErrInvalid
	}
	prefix := "arn:aws:rolesanywhere:" + f.Region + ":" + f.AccountID + ":"
	uuid := `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`
	for kind, value := range map[string]string{"trust-anchor": f.TrustAnchorARN, "profile": f.ProfileARN} {
		if !strings.HasPrefix(value, prefix+kind+"/") || !match("^"+uuid+"$", strings.TrimPrefix(value, prefix+kind+"/")) {
			return Profile{}, api.ErrInvalid
		}
	}
	rolePrefix := "arn:aws:iam::" + f.AccountID + ":role/"
	if !strings.HasPrefix(f.RoleARN, rolePrefix) {
		return Profile{}, api.ErrInvalid
	}
	role := strings.TrimPrefix(f.RoleARN, rolePrefix)
	if len(role) > 576 || !match(`^([A-Za-z0-9+=,.@_-]+/)*[A-Za-z0-9+=,.@_-]{1,64}$`, role) {
		return Profile{}, api.ErrInvalid
	}
	for _, segment := range strings.Split(role, "/") {
		if segment == "." || segment == ".." {
			return Profile{}, api.ErrInvalid
		}
	}
	var e wire.Encoder
	for _, value := range []string{"roger.aws-profile.v1", f.ProfileID, f.DisplayName, f.SSOStartURL, f.SSORegion, f.AccountID, f.BootstrapRole, f.Region, f.TrustAnchorARN, f.ProfileARN, f.RoleARN, f.CertificateOU, f.PermissionScope} {
		if err := e.String([]byte(value)); err != nil {
			return Profile{}, err
		}
	}
	e.Uint32(f.Duration)
	return Profile{fields: f, revision: sha256.Sum256(e.Bytes())}, nil
}

// Fields returns a copy of all validated public settings.
func (p Profile) Fields() Fields { return p.fields }

// Revision returns the SHA-256 of the canonical profile encoding.
func (p Profile) Revision() [32]byte { return p.revision }
