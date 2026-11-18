package rogercli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/awsprofile"
)

func testAWSProfile(t *testing.T) awsprofile.Profile {
	t.Helper()
	p, err := awsprofile.New(awsprofile.Fields{V: 1, ProfileID: "acme-dns", DisplayName: "ACME DNS",
		SSOStartURL: "https://example.awsapps.com/start", SSORegion: "us-east-2", AccountID: "123456789012",
		BootstrapRole: "RogerBootstrap", Region: "us-east-2",
		TrustAnchorARN: "arn:aws:rolesanywhere:us-east-2:123456789012:trust-anchor/00000000-0000-4000-8000-000000000001",
		ProfileARN:     "arn:aws:rolesanywhere:us-east-2:123456789012:profile/00000000-0000-4000-8000-000000000002",
		RoleARN:        "arn:aws:iam::123456789012:role/RogerAcmeDns", CertificateOU: "RogerAcmeDns",
		PermissionScope: "TXT changes for ACME challenges", Duration: 900})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAWSExecOptionsRequireExplicitCommand(t *testing.T) {
	valid := []string{"--profile-file", "profile.json", "--reason", "test", "--", "aws", "sts", "get-caller-identity"}
	o, err := parseAWSExecOptions(valid, io.Discard)
	if err != nil || len(o.command) != 3 {
		t.Fatal("valid options rejected", err)
	}
	for _, invalid := range [][]string{
		{"--reason", "test", "--", "true"},
		{"--profile-file", "profile.json", "--", "true"},
		{"--profile-file", "profile.json", "--reason", "test", "true"},
		{"--profile-file", "profile.json", "--reason", "test", "--timeout", "29s", "--", "true"},
	} {
		if _, err := parseAWSExecOptions(invalid, io.Discard); err == nil {
			t.Fatal("accepted invalid options", invalid)
		}
	}
}

func TestAWSExecAcceptsOwnSignedProposalEnvelope(t *testing.T) {
	path, _ := testConfig(t)
	if code := Run(context.Background(), []string{"--config", path, "identity", "init"}, io.Discard, io.Discard); code != 0 {
		t.Fatal("identity setup")
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	client, err := newBrokerClient(c)
	if err != nil {
		t.Fatal(err)
	}
	o, err := parseAWSProposalOptions(awsProfileArgs("proposal.json"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := buildAWSProfileProposal(o, c.RequesterID, c.BrokerURL, client.signer, uint64(time.Now().Unix()), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(proposal)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := awsProfileFromFile(body, c, client)
	if err != nil || profile.Fields().ProfileID != o.profile.Fields().ProfileID {
		t.Fatal("signed envelope rejected", err)
	}
	proposal.AuthorID = "other"
	body, _ = json.Marshal(proposal)
	if _, err := awsProfileFromFile(body, c, client); err == nil {
		t.Fatal("accepted another author")
	}
}

func TestAWSCredentialPlaintextIsStrictAndBound(t *testing.T) {
	p := testAWSProfile(t)
	revision := p.Revision()
	now := uint64(time.Now().Unix())
	r := api.AWSRequest{RequestID: "0123456789abcdef0123456789abcdef", ProfileID: p.Fields().ProfileID,
		ProfileRevision: revision[:], Duration: 900}
	value := awsCredentialPlaintext{V: 1, RequestID: r.RequestID, ProfileID: r.ProfileID,
		ProfileRevision: revision[:], RoleARN: p.Fields().RoleARN, AccessKeyID: "ASIA0123456789ABCDEF",
		SecretAccessKey: "synthetic-secret-value", SessionToken: "synthetic-session-token", Expiration: now + 900}
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := validateAWSCredentials(body, r, p, now)
	if err != nil || len(credentials) != 3 || !bytes.Equal(credentials[2], []byte(value.SessionToken)) {
		t.Fatal("valid credentials rejected", err)
	}
	mutations := []func(*awsCredentialPlaintext){
		func(v *awsCredentialPlaintext) { v.RequestID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
		func(v *awsCredentialPlaintext) { v.ProfileID = "other" },
		func(v *awsCredentialPlaintext) { v.ProfileRevision[0] ^= 1 },
		func(v *awsCredentialPlaintext) { v.RoleARN += "Other" },
		func(v *awsCredentialPlaintext) { v.AccessKeyID = "short" },
		func(v *awsCredentialPlaintext) { v.SecretAccessKey = "bad\nvalue" },
		func(v *awsCredentialPlaintext) { v.Expiration = now },
		func(v *awsCredentialPlaintext) { v.Expiration = now + 991 },
	}
	for i, mutate := range mutations {
		changed := value
		changed.ProfileRevision = bytes.Clone(value.ProfileRevision)
		mutate(&changed)
		encoded, _ := json.Marshal(changed)
		if _, err := validateAWSCredentials(encoded, r, p, now); err == nil {
			t.Fatalf("accepted mutation %d", i)
		}
	}
	unknown := append(bytes.TrimSuffix(body, []byte("}")), []byte(`,"extra":true}`)...)
	if _, err := validateAWSCredentials(unknown, r, p, now); err == nil {
		t.Fatal("accepted unknown field")
	}
	duplicate := append(bytes.TrimSuffix(body, []byte("}")), []byte(`,"v":1}`)...)
	if _, err := validateAWSCredentials(duplicate, r, p, now); err == nil {
		t.Fatal("accepted duplicate field")
	}
}
