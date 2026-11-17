package rogercli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/awsprofile"
	"github.com/joshpearce/roger/internal/intents"
	"golang.org/x/crypto/ssh"
)

type awsProposalOptions struct {
	profile  awsprofile.Profile
	grants   []string
	out      string
	lifetime time.Duration
}

func parseAWSProposalOptions(args []string, stderr io.Writer) (awsProposalOptions, error) {
	var o awsProposalOptions
	if len(args) == 0 || args[0] != "propose-profile" {
		return o, errors.New("use aws propose-profile --out FILE with all profile flags")
	}
	flags := flag.NewFlagSet("aws propose-profile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	f := awsprofile.Fields{V: 1}
	required := []struct {
		name  string
		value *string
	}{
		{"name", &f.ProfileID}, {"display-name", &f.DisplayName}, {"sso-url", &f.SSOStartURL},
		{"sso-region", &f.SSORegion}, {"sso-account", &f.AccountID}, {"sso-role", &f.BootstrapRole},
		{"region", &f.Region}, {"trust-anchor-arn", &f.TrustAnchorARN}, {"profile-arn", &f.ProfileARN},
		{"role-arn", &f.RoleARN}, {"certificate-ou", &f.CertificateOU}, {"expected-scope", &f.PermissionScope},
		{"out", &o.out},
	}
	for _, field := range required {
		flags.StringVar(field.value, field.name, "", "required public configuration")
	}
	duration := flags.Duration("duration", 15*time.Minute, "AWS session duration (15m only)")
	flags.DurationVar(&o.lifetime, "lifetime", 15*time.Minute, "signed proposal validity (5m to 1h, whole seconds)")
	var grants sourceFlags
	flags.Var(&grants, "grant", "requester ID proposed for separate phone approval (repeatable)")
	if err := flags.Parse(args[1:]); err != nil {
		return o, err
	}
	if flags.NArg() != 0 {
		return o, errors.New("aws propose-profile accepts flags only")
	}
	var missing []string
	for _, field := range required {
		if *field.value == "" {
			missing = append(missing, "--"+field.name)
		}
	}
	if len(missing) > 0 {
		return o, fmt.Errorf("required flags: %s", strings.Join(missing, ", "))
	}
	if *duration != 15*time.Minute {
		return o, errors.New("duration must be 15m")
	}
	if o.lifetime < 5*time.Minute || o.lifetime > time.Hour || o.lifetime%time.Second != 0 {
		return o, errors.New("lifetime must be 300 to 3600 whole seconds")
	}
	f.Duration = 900
	profile, err := awsprofile.New(f)
	if err != nil {
		return o, errors.New("invalid or unsupported profile configuration")
	}
	o.profile = profile
	o.grants = append([]string{}, grants...)
	sort.Strings(o.grants)
	if len(o.grants) > 32 {
		return o, errors.New("at most 32 proposed grants are allowed")
	}
	for i, id := range o.grants {
		if !idPattern.MatchString(id) || i > 0 && id == o.grants[i-1] {
			return o, errors.New("proposed grants must be unique requester IDs")
		}
	}
	if o.out == "-" {
		return o, errors.New("--out must name a new file")
	}
	return o, nil
}

func buildAWSProfileProposal(o awsProposalOptions, author, audience string, signer ssh.Signer, now uint64, entropy io.Reader) (api.AWSProfileProposal, error) {
	var r api.AWSProfileProposal
	if _, err := awsprofile.New(o.profile.Fields()); err != nil {
		return r, err
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 || o.lifetime < 5*time.Minute || o.lifetime > time.Hour || o.lifetime%time.Second != 0 {
		return r, errInvalid
	}
	lifetime := uint64(o.lifetime / time.Second)
	if now > math.MaxUint64-lifetime {
		return r, errInvalid
	}
	var random [48]byte
	if _, err := io.ReadFull(entropy, random[:]); err != nil {
		return r, err
	}
	profile, err := json.Marshal(o.profile.Fields())
	if err != nil {
		return r, err
	}
	r = api.AWSProfileProposal{V: 1, Operation: "aws-profile-proposal", ProposalID: hex.EncodeToString(random[:16]), Nonce: append([]byte(nil), random[16:]...), AuthorID: author, CreatedAt: now, ExpiresAt: now + lifetime, Profile: profile, RequestedGrants: append([]string{}, o.grants...)}
	intent, err := intents.AWSProfileProposal(r, audience)
	if err != nil {
		return r, err
	}
	signature, err := signer.Sign(entropy, intent.Message())
	if err != nil {
		return r, err
	}
	r.IntentSignature = signature.Blob
	return r, nil
}

func aws(ctx context.Context, configPath string, args []string, out, stderr io.Writer) int {
	fail := func(err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return 1 }
	o, err := parseAWSProposalOptions(args, stderr)
	if err != nil {
		return fail(err)
	}
	if err = ctx.Err(); err != nil {
		return fail(err)
	}
	c, err := loadConfig(configPath)
	if err != nil {
		return fail(err)
	}
	client, err := newBrokerClient(c)
	if err != nil {
		return fail(err)
	}
	proposal, err := buildAWSProfileProposal(o, c.RequesterID, c.BrokerURL, client.signer, uint64(time.Now().Unix()), rand.Reader)
	if err != nil {
		return fail(err)
	}
	body, err := json.MarshalIndent(proposal, "", "  ")
	if err != nil {
		return fail(err)
	}
	// Verify the exported boundary too: no malformed envelope can be published.
	if _, err = intents.ParseAWSProfileProposal(body, c.BrokerURL); err != nil {
		return fail(err)
	}
	destination, err := expand(o.out)
	if err != nil {
		return fail(err)
	}
	if err = ctx.Err(); err != nil {
		return fail(err)
	}
	if err = exclusiveWrite(destination, append(body, '\n')); err != nil {
		return fail(err)
	}
	_, err = fmt.Fprintln(out, "Signed public profile proposal exported. Paste its contents into phone AWS Settings for review. Nothing was submitted to the broker or AWS.")
	if err != nil {
		return fail(err)
	}
	return 0
}
