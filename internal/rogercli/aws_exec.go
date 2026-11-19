package rogercli

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/awsprofile"
	"github.com/joshpearce/roger/internal/intents"
	"github.com/joshpearce/roger/internal/sealed"
	"github.com/joshpearce/roger/internal/wire"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

type awsExecOptions struct {
	profileFile string
	reason      string
	timeout     time.Duration
	command     []string
}

func awsExecCommand(o *awsExecOptions) *cobra.Command {
	c := &cobra.Command{Use: "exec -- COMMAND...", Short: "Run a command with phone-approved AWS credentials", Example: "roger aws exec --profile-file profile.json --reason 'Check identity' -- aws sts get-caller-identity", ValidArgsFunction: cobra.NoFileCompletions}
	flags := c.Flags()
	flags.StringVar(&o.profileFile, "profile-file", "", "validated public AWS profile JSON")
	flags.StringVar(&o.reason, "reason", "", "reason shown for phone approval")
	flags.DurationVar(&o.timeout, "timeout", 300*time.Second, "request lifetime")
	c.Args = func(cmd *cobra.Command, args []string) error {
		if !validRequestText(o.reason) {
			return errors.New("invalid --reason")
		}
		o.command = append([]string(nil), args...)
		separator := cmd.ArgsLenAtDash() == 0
		if o.profileFile == "" || o.reason == "" || len(o.command) == 0 || !separator {
			return errors.New("exec requires --profile-file FILE --reason TEXT -- COMMAND")
		}
		if o.timeout < 30*time.Second || o.timeout > 300*time.Second || o.timeout%time.Second != 0 {
			return errors.New("timeout must be 30 to 300 whole seconds")
		}
		return nil
	}
	return c
}

func awsFields(r api.AWSRequest, audience string) wire.AWSIntentFields {
	return wire.AWSIntentFields{RequestID: r.RequestID, Nonce: r.Nonce, Audience: audience,
		RequesterID: r.RequesterID, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
		ProfileID: r.ProfileID, ProfileRevision: r.ProfileRevision, Duration: r.Duration,
		Reason: r.Reason, RecipientKey: r.RecipientKey}
}

func awsExecRequest(ctx context.Context, configPath string, o awsExecOptions, out, stderr io.Writer) int {
	fail := func(code int, err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return code }
	c, err := loadConfig(configPath)
	if err != nil {
		return fail(1, err)
	}
	root := runtimeDir(configPath)
	if err = sweep(root, time.Now()); err != nil {
		return fail(1, err)
	}
	profileData, err := readFile(o.profileFile, false)
	if err != nil {
		return fail(1, errors.New("could not read profile file"))
	}
	client, err := newBrokerClient(c)
	if err != nil {
		return fail(1, err)
	}
	profile, err := awsProfileFromFile(profileData, c, client)
	if err != nil {
		return fail(1, errors.New("invalid or unsupported profile file"))
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return fail(1, errors.New("recipient key generation failed"))
	}
	defer func() { key = nil }()
	var random [48]byte
	if _, err = rand.Read(random[:]); err != nil {
		return fail(1, errors.New("request entropy failed"))
	}
	now := uint64(time.Now().Unix())
	revision := profile.Revision()
	r := api.AWSRequest{V: 1, Operation: "aws-session", RequestID: hex.EncodeToString(random[:16]),
		Nonce: append([]byte(nil), random[16:]...), RequesterID: c.RequesterID, CreatedAt: now,
		ExpiresAt: now + uint64(o.timeout/time.Second), ProfileID: profile.Fields().ProfileID,
		ProfileRevision: append([]byte(nil), revision[:]...), Duration: profile.Fields().Duration,
		Reason: o.reason, RecipientKey: key.PublicKey().Bytes()}
	intent, err := intents.AWS(r, c.BrokerURL)
	if err != nil {
		return fail(1, errors.New("invalid AWS request metadata"))
	}
	signature, err := client.signer.Sign(rand.Reader, intent.Message())
	if err != nil {
		return fail(1, errors.New("intent signing failed"))
	}
	r.IntentSignature = signature.Blob
	body, err := json.Marshal(r)
	if err != nil {
		return fail(1, errors.New("request encoding failed"))
	}
	if _, err = fmt.Fprintln(stderr, "Request:", r.RequestID); err != nil {
		return 1
	}
	wait, cancel := context.WithDeadline(ctx, time.Unix(int64(r.ExpiresAt), 0))
	defer cancel()
	state, code, err := waitForAWSDecision(wait, client, r.RequestID, body)
	if err != nil {
		return fail(code, err)
	}
	if state.CreatedAt != r.CreatedAt || state.ExpiresAt != r.ExpiresAt {
		return fail(5, errors.New("mismatched broker times"))
	}
	switch state.State {
	case "denied":
		_, _ = fmt.Fprintln(stderr, "roger: denied:", safeText(state.DenialCode))
		if state.DenialReason != nil {
			_, _ = fmt.Fprintln(stderr, "Text from the approver:\n"+safeText(*state.DenialReason))
		}
		return 2
	case "expired":
		return fail(3, errors.New("request expired"))
	case "released":
	default:
		return fail(5, errors.New("unexpected broker state"))
	}
	ciphertext, err := base64.StdEncoding.Strict().DecodeString(state.SealedResult)
	if err != nil || base64.StdEncoding.EncodeToString(ciphertext) != state.SealedResult {
		return fail(4, sealed.ErrInvalid)
	}
	plaintext, err := sealed.OpenAWS(ciphertext, awsFields(r, c.BrokerURL), key)
	key = nil
	if err != nil {
		return fail(4, sealed.ErrInvalid)
	}
	defer clear(plaintext)
	credentials, err := validateAWSCredentials(plaintext, r, profile, uint64(time.Now().Unix()))
	if err != nil {
		return fail(4, err)
	}
	defer func() {
		for _, value := range credentials {
			clear(value)
		}
	}()
	command := secretOptions{command: o.command, bindings: []secretBinding{
		{variable: "AWS_ACCESS_KEY_ID"}, {variable: "AWS_SECRET_ACCESS_KEY"}, {variable: "AWS_SESSION_TOKEN"},
	}}
	return runSecretCommand(ctx, root, r.RequestID, command, credentials, out, stderr)
}

// Accept the public profile object or Roger's existing signed proposal export.
// An envelope must be authored by and signed with this configured requester.
func awsProfileFromFile(data []byte, c config, client *brokerClient) (awsprofile.Profile, error) {
	if profile, err := awsprofile.Parse(data); err == nil {
		return profile, nil
	}
	proposal, err := intents.ParseAWSProfileProposal(data, c.BrokerURL)
	if err != nil || proposal.AuthorID != c.RequesterID {
		return awsprofile.Profile{}, errInvalid
	}
	intent, err := intents.AWSProfileProposal(proposal, c.BrokerURL)
	if err != nil || client.signer.PublicKey().Verify(intent.Message(), &ssh.Signature{
		Format: ssh.KeyAlgoED25519, Blob: proposal.IntentSignature,
	}) != nil {
		return awsprofile.Profile{}, errInvalid
	}
	return awsprofile.Parse(proposal.Profile)
}

func waitForAWSDecision(ctx context.Context, client *brokerClient, id string, body []byte) (api.State, int, error) {
	var state api.State
	created := false
	backoff := 200 * time.Millisecond
	for {
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return state, 3, errors.New("request expired")
			}
			return state, 1, ctx.Err()
		}
		method, target, payload := http.MethodPost, "/v1/aws/requests", body
		if created {
			method, target, payload = http.MethodGet, "/v1/aws/requests/"+id+"?wait=30", nil
		}
		err := client.call(ctx, method, target, payload, &state)
		if err == nil {
			if state.V != 1 || state.RequestID != id {
				return state, 5, errors.New("mismatched broker response")
			}
			created = true
			if state.State != "pending" {
				return state, 0, nil
			}
			backoff = 200 * time.Millisecond
			continue
		}
		var remote *brokerError
		if errors.As(err, &remote) {
			if remote.status == 400 || remote.status == 401 || remote.status == 403 || remote.status == 409 {
				return state, 5, err
			}
			if remote.status == 404 {
				created = false
			} else {
				created = true
			}
		} else {
			created = true
		}
		var jitter [1]byte
		if _, randomErr := rand.Read(jitter[:]); randomErr != nil {
			return state, 1, randomErr
		}
		timer := time.NewTimer(backoff + time.Duration(jitter[0])*time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
		if backoff < 3*time.Second {
			backoff *= 2
		}
	}
}

type awsCredentialPlaintext struct {
	V               int    `json:"v"`
	RequestID       string `json:"requestId"`
	ProfileID       string `json:"profileId"`
	ProfileRevision []byte `json:"profileRevision"`
	RoleARN         string `json:"roleArn"`
	AccessKeyID     string `json:"accessKeyId"`
	SecretAccessKey string `json:"secretAccessKey"`
	SessionToken    string `json:"sessionToken"`
	Expiration      uint64 `json:"expiration"`
}

var awsAccessKeyPattern = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)

func validateAWSCredentials(data []byte, request api.AWSRequest, profile awsprofile.Profile, now uint64) ([][]byte, error) {
	if err := required(data, "v", "requestId", "profileId", "profileRevision", "roleArn", "accessKeyId", "secretAccessKey", "sessionToken", "expiration"); err != nil {
		return nil, errors.New("invalid AWS credential plaintext")
	}
	var value awsCredentialPlaintext
	if err := api.DecodeV1(data, &value); err != nil {
		return nil, errors.New("invalid AWS credential plaintext")
	}
	revision := profile.Revision()
	validText := func(s string, maximum int) bool {
		return s != "" && len(s) <= maximum && utf8.ValidString(s) && !bytes.ContainsAny([]byte(s), "\x00\r\n")
	}
	if value.RequestID != request.RequestID || value.ProfileID != request.ProfileID ||
		!bytes.Equal(value.ProfileRevision, request.ProfileRevision) || !bytes.Equal(value.ProfileRevision, revision[:]) ||
		value.RoleARN != profile.Fields().RoleARN || !awsAccessKeyPattern.MatchString(value.AccessKeyID) ||
		!validText(value.SecretAccessKey, 4096) || !validText(value.SessionToken, 16_384) ||
		value.Expiration <= now || value.Expiration > now+uint64(request.Duration)+90 {
		return nil, errors.New("invalid AWS credential plaintext")
	}
	return [][]byte{[]byte(value.AccessKeyID), []byte(value.SecretAccessKey), []byte(value.SessionToken)}, nil
}
