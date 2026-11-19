package rogercli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/awsprofile"
	"github.com/joshpearce/roger/internal/intents"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

type awsProposalOptions struct {
	profile  awsprofile.Profile
	grants   []string
	out      string
	lifetime time.Duration
	submit   bool
}

func awsProposalCommand(o *awsProposalOptions) *cobra.Command {
	c := &cobra.Command{Use: "propose-profile", Short: "Sign a public AWS profile for phone review", Example: "roger aws propose-profile --name acme-dns --display-name 'ACME DNS' --sso-url https://example.awsapps.com/start --sso-region us-east-2 --sso-account 123456789012 --sso-role RogerBootstrap --region us-east-2 --trust-anchor-arn arn:aws:rolesanywhere:us-east-2:123456789012:trust-anchor/00000000-0000-4000-8000-000000000001 --profile-arn arn:aws:rolesanywhere:us-east-2:123456789012:profile/00000000-0000-4000-8000-000000000002 --role-arn arn:aws:iam::123456789012:role/RogerAcmeDns --certificate-ou RogerAcmeDns --expected-scope 'TXT changes for ACME challenges' --out profile.json", ValidArgsFunction: cobra.NoFileCompletions}
	flags := c.Flags()
	f := awsprofile.Fields{V: 1}
	required := []struct {
		name  string
		value *string
	}{
		{"name", &f.ProfileID}, {"display-name", &f.DisplayName}, {"sso-url", &f.SSOStartURL},
		{"sso-region", &f.SSORegion}, {"sso-account", &f.AccountID}, {"sso-role", &f.BootstrapRole},
		{"region", &f.Region}, {"trust-anchor-arn", &f.TrustAnchorARN}, {"profile-arn", &f.ProfileARN},
		{"role-arn", &f.RoleARN}, {"certificate-ou", &f.CertificateOU}, {"expected-scope", &f.PermissionScope},
	}
	for _, field := range required {
		flags.StringVar(field.value, field.name, "", "required public configuration")
		_ = c.MarkFlagRequired(field.name)
	}
	flags.StringVar(&o.out, "out", "", "export to a new file without network calls")
	flags.BoolVar(&o.submit, "submit", false, "submit for phone configuration review")
	duration := flags.Duration("duration", 15*time.Minute, "AWS session duration (15m only)")
	flags.DurationVar(&o.lifetime, "lifetime", 15*time.Minute, "signed proposal validity (5m to 1h, whole seconds)")
	var grants []string
	flags.StringArrayVar(&grants, "grant", nil, "requester ID proposed for separate phone approval (repeatable)")
	c.MarkFlagsOneRequired("out", "submit")
	c.MarkFlagsMutuallyExclusive("out", "submit")
	c.Args = func(_ *cobra.Command, args []string) error {
		if len(args) != 0 {
			return errors.New("aws propose-profile accepts flags only")
		}
		var missing []string
		for _, field := range required {
			if *field.value == "" {
				missing = append(missing, "--"+field.name)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("required flags: %s", strings.Join(missing, ", "))
		}
		if *duration != 15*time.Minute {
			return errors.New("duration must be 15m")
		}
		if o.lifetime < 5*time.Minute || o.lifetime > time.Hour || o.lifetime%time.Second != 0 {
			return errors.New("lifetime must be 300 to 3600 whole seconds")
		}
		f.Duration = 900
		profile, err := awsprofile.New(f)
		if err != nil {
			return errors.New("invalid or unsupported profile configuration")
		}
		o.profile = profile
		o.grants = append([]string{}, grants...)
		sort.Strings(o.grants)
		if len(o.grants) > 32 {
			return errors.New("at most 32 proposed grants are allowed")
		}
		for i, id := range o.grants {
			if !idPattern.MatchString(id) || i > 0 && id == o.grants[i-1] {
				return errors.New("proposed grants must be unique requester IDs")
			}
		}
		if (o.out == "") == !o.submit {
			return errors.New("choose exactly one of --out FILE or --submit")
		}
		if o.out == "-" {
			return errors.New("--out must name a new file")
		}
		return nil
	}
	return c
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

func awsPropose(ctx context.Context, configPath string, o awsProposalOptions, out, stderr io.Writer) int {
	fail := func(err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return 1 }
	var err error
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
	if o.submit {
		return submitAWSProposal(ctx, client, proposal, out, stderr)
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

// submit-profile retries the exact previously exported proposal, including its ID.
func awsProposalOnline(ctx context.Context, configPath, command, value string, out, stderr io.Writer) int {
	fail := func(err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return 1 }
	c, err := loadConfig(configPath)
	if err != nil {
		return fail(err)
	}
	client, err := newBrokerClient(c)
	if err != nil {
		return fail(err)
	}
	if command == "submit-profile" {
		body, err := readFile(value, false)
		if err != nil {
			return fail(err)
		}
		p, err := intents.ParseAWSProfileProposal(body, c.BrokerURL)
		if err != nil {
			return fail(errors.New("invalid signed proposal"))
		}
		if p.AuthorID != c.RequesterID {
			return fail(errors.New("proposal author does not match configured requester"))
		}
		return submitAWSProposal(ctx, client, p, out, stderr)
	}
	if !requestPattern.MatchString(value) {
		return fail(errors.New("invalid proposal ID"))
	}
	var state api.AWSProposalState
	if err := client.call(ctx, "GET", "/v1/aws/profile-proposals/"+value, nil, &state); err != nil {
		return fail(err)
	}
	return printAWSProposalState(state, value, out, stderr)
}
func submitAWSProposal(ctx context.Context, client *brokerClient, p api.AWSProfileProposal, out, stderr io.Writer) int {
	body, err := json.Marshal(p)
	var state api.AWSProposalState
	if err == nil {
		err = client.call(ctx, "POST", "/v1/aws/profile-proposals", body, &state)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "roger: proposal %s submission unconfirmed: %v; check aws profile-status --id %s before creating another proposal\n", p.ProposalID, err, p.ProposalID)
		return 1
	}
	return printAWSProposalState(state, p.ProposalID, out, stderr)
}
func printAWSProposalState(state api.AWSProposalState, id string, out, stderr io.Writer) int {
	if state.V != 1 || state.ProposalID != id || state.Proposal != nil || (state.State != "pending" && state.State != "accepted" && state.State != "denied" && state.State != "expired") {
		_, _ = fmt.Fprintln(stderr, "roger: invalid broker proposal status")
		return 1
	}
	if _, err := fmt.Fprintf(out, "Proposal %s: %s (broker status). No AWS enrollment or credential delivery is reported.\n", id, state.State); err != nil {
		return 1
	}
	return 0
}
