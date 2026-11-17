// Package awscert independently verifies the public phone certificate fixtures.
// It implements no provider client or credential issuance.
package awscert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestPhoneCertificateFixtures(t *testing.T) {
	data, err := os.ReadFile("../../fixtures/vectors/aws-certificates.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Plan struct {
			Generation                          string
			OU                                  string
			CAPoint, AuthenticationPoint        []byte
			CASerial, LeafSerial                []byte
			NotBefore, CANotAfter, LeafNotAfter int64
		}
		CACertificate, LeafCertificate []byte
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 2 {
		t.Fatal("missing time encoding vectors")
	}
	for _, v := range vectors {
		ca, err := x509.ParseCertificate(v.CACertificate)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(v.LeafCertificate)
		if err != nil {
			t.Fatal(err)
		}
		if err := ca.CheckSignatureFrom(ca); err != nil {
			t.Fatal(err)
		}
		if err := leaf.CheckSignatureFrom(ca); err != nil {
			t.Fatal(err)
		}
		root := x509.NewCertPool()
		root.AddCert(ca)
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: root, CurrentTime: time.Unix(v.Plan.NotBefore+60, 0), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
			t.Fatal(err)
		}
		for i, cert := range []*x509.Certificate{ca, leaf} {
			isCA := i == 0
			point, serial, end, cn, usage := v.Plan.AuthenticationPoint, v.Plan.LeafSerial, v.Plan.LeafNotAfter, "roger-"+v.Plan.Generation, x509.KeyUsageDigitalSignature
			if isCA {
				point, serial, end, cn, usage = v.Plan.CAPoint, v.Plan.CASerial, v.Plan.CANotAfter, "roger-ca-"+v.Plan.Generation, x509.KeyUsageCertSign
			}
			pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
			if !ok || pub.Curve != elliptic.P256() {
				t.Fatal("wrong public key type")
			}
			encoded, err := pub.Bytes()
			if err != nil || !bytes.Equal(encoded, point) {
				t.Fatal("wrong public key")
			}
			if cert.Version != 3 || cert.SignatureAlgorithm != x509.ECDSAWithSHA256 || cert.IsCA != isCA || !cert.BasicConstraintsValid || cert.KeyUsage != usage {
				t.Fatal("incorrect constraints or algorithms")
			}
			if isCA && (!cert.MaxPathLenZero || cert.MaxPathLen != 0) {
				t.Fatal("CA path length")
			}
			if cert.Subject.CommonName != cn || len(cert.Subject.OrganizationalUnit) != 1 || cert.Subject.OrganizationalUnit[0] != v.Plan.OU || !bytes.Equal(cert.RawIssuer, ca.RawSubject) {
				t.Fatal("incorrect names")
			}
			if !bytes.Equal(cert.SerialNumber.Bytes(), serial) || cert.NotBefore.Unix() != v.Plan.NotBefore || cert.NotAfter.Unix() != end {
				t.Fatal("incorrect validity or serial")
			}
			ski := sha256.Sum256(point)
			if !bytes.Equal(cert.SubjectKeyId, ski[:]) || !bytes.Equal(cert.AuthorityKeyId, ca.SubjectKeyId) {
				t.Fatal("incorrect key identifiers")
			}
			if len(cert.Extensions) != 4 || len(cert.UnhandledCriticalExtensions) != 0 {
				t.Fatal("unexpected extensions")
			}
			for _, ext := range cert.Extensions {
				if (ext.Id.String() == "2.5.29.19" || ext.Id.String() == "2.5.29.15") != ext.Critical {
					t.Fatal("incorrect critical extension")
				}
			}
		}
		wrong := *ca
		wrong.PublicKey = leaf.PublicKey
		if leaf.CheckSignatureFrom(&wrong) == nil {
			t.Fatal("accepted substituted CA key")
		}
	}
}
