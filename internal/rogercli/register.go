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
	"os"
	"path/filepath"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"golang.org/x/crypto/ssh"
)

func registerRequester(ctx context.Context, path string, args []string, out, stderr io.Writer) int {
	fail := func(err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return 1 }
	flags := flag.NewFlagSet("register", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var origin, label, id, ca string
	flags.StringVar(&origin, "broker", "", "HTTPS broker origin (required for first registration)")
	flags.StringVar(&label, "name", "", "requester name shown on the phone")
	flags.StringVar(&id, "id", "", "requester ID (generated when omitted)")
	flags.StringVar(&ca, "ca", "", "CA fingerprint selecting a phone (required only with multiple paired phones)")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return 1
	}
	c, err := loadConfig(path)
	if os.IsNotExist(err) {
		if origin == "" {
			return fail(errors.New("first registration requires --broker https://HOST:PORT"))
		}
		if id == "" {
			var random [8]byte
			if _, err = rand.Read(random[:]); err != nil {
				return fail(err)
			}
			id = "agent-" + hex.EncodeToString(random[:])
		}
		if label == "" {
			label, err = os.Hostname()
			if err != nil {
				return fail(err)
			}
		}
		c = config{BrokerURL: origin, RequesterID: id, IdentityFile: filepath.Join(filepath.Dir(path), "identity"), KnownHostsFile: filepath.Join(filepath.Dir(path), "known_hosts"), Label: label, EnrollmentCA: ca}
		if !idPattern.MatchString(id) || len(label) == 0 || len(label) > 256 {
			return fail(errInvalid)
		}
		if err = privateDir(filepath.Dir(path)); err != nil {
			return fail(err)
		}
		// Never replace an identity, including one left by an interrupted setup.
		if _, err = os.Lstat(c.IdentityFile); os.IsNotExist(err) {
			if err = identity(c, io.Discard); err != nil {
				return fail(err)
			}
		} else if err != nil {
			return fail(err)
		}
		// Validate origin and key before publishing the configuration.
		if _, err = newBrokerClient(c); err != nil {
			return fail(err)
		}
		body, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			return fail(err)
		}
		if err = exclusiveWrite(path, append(body, '\n')); err != nil {
			return fail(err)
		}
	} else if err != nil {
		return fail(err)
	}
	if origin != "" && origin != c.BrokerURL || id != "" && id != c.RequesterID || label != "" && c.Label != "" && label != c.Label || ca != "" && c.EnrollmentCA != "" && ca != c.EnrollmentCA {
		return fail(errors.New("registration options differ from existing config; use a separate --config for a new identity"))
	}
	if label == "" {
		label = c.Label
	}
	if label == "" {
		label = c.RequesterID
	}
	if ca == "" {
		ca = c.EnrollmentCA
	}
	client, err := newBrokerClient(c)
	if err != nil {
		return fail(err)
	}
	body, err := json.Marshal(api.RequesterRegistration{V: 1, ID: c.RequesterID, Label: label, PublicKey: string(ssh.MarshalAuthorizedKey(client.signer.PublicKey())), CAFingerprint: ca})
	if err != nil {
		return fail(err)
	}
	var state api.Enrollment
	if err = client.call(ctx, "POST", "/v1/requesters", body, &state); err != nil {
		return fail(err)
	}
	_, _ = fmt.Fprintf(stderr, "Requester: %s\nKey: %s\nWaiting for phone enrollment approval…\n", c.RequesterID, ssh.FingerprintSHA256(client.signer.PublicKey()))
	deadline := time.NewTimer(10 * time.Minute)
	defer deadline.Stop()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		if state.V != 1 || state.ID != c.RequesterID || state.PublicKey != string(ssh.MarshalAuthorizedKey(client.signer.PublicKey())) || state.Fingerprint != ssh.FingerprintSHA256(client.signer.PublicKey()) {
			return fail(errors.New("registration response does not match this identity"))
		}
		switch state.State {
		case "approved":
			_, err = fmt.Fprintf(out, "Registered %s. Allowed hosts: %v\n", state.ID, state.Hosts)
			if err != nil {
				return fail(err)
			}
			return 0
		case "denied":
			_, _ = fmt.Fprintln(stderr, "Requester enrollment denied.")
			return 2
		case "pending":
		default:
			return fail(errors.New("invalid enrollment state"))
		}
		select {
		case <-ctx.Done():
			return fail(ctx.Err())
		case <-deadline.C:
			return fail(errors.New("enrollment still pending; rerun register to resume"))
		case <-tick.C:
		}
		if err = client.call(ctx, "GET", "/v1/requesters/me", nil, &state); err != nil {
			if !registrationRetryable(err) {
				return fail(err)
			}
		}
	}
}

func registrationRetryable(err error) bool {
	var failure *brokerError
	if errors.As(err, &failure) {
		return failure.status == 429 || failure.status >= 500
	}
	return err.Error() == "broker network failure"
}
