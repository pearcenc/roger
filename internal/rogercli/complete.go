package rogercli

import (
	"bytes"
	"errors"
	"strconv"
	"strings"

	"github.com/joshpearce/roger/internal/sshcert"
	"github.com/joshpearce/roger/internal/wire"
	"golang.org/x/crypto/ssh"
)

func verifyCertificate(body []byte, r request, leaf ssh.PublicKey, caFingerprint string) (*ssh.Certificate, error) {
	cert, err := sshcert.ParseText(string(body))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(cert.Key.Marshal(), leaf.Marshal()) {
		return nil, errors.New("certificate leaf does not match request")
	}
	if cert.KeyId != "roger:"+r.RequestID {
		return nil, errors.New("certificate request ID does not match")
	}
	if ssh.FingerprintSHA256(cert.SignatureKey) != caFingerprint {
		return nil, errors.New("certificate CA does not match the paired phone")
	}
	if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != r.HostID+":"+r.Account ||
		cert.CriticalOptions["source-address"] != strings.Join(r.SourceAddresses, ",") {
		return nil, errors.New("certificate scope does not match request")
	}
	if !wire.ValidCertificateDuration(r.DurationSeconds) ||
		cert.ValidBefore-cert.ValidAfter != uint64(r.DurationSeconds)+wire.CertificateBackdateSeconds ||
		cert.ValidBefore-uint64(r.DurationSeconds) >= r.ExpiresAt ||
		(cert.ValidBefore-uint64(r.DurationSeconds) < r.CreatedAt && r.CreatedAt-(cert.ValidBefore-uint64(r.DurationSeconds)) > 90) {
		return nil, errors.New("certificate approval window does not match request")
	}
	return cert, nil
}

func checkCertificate(body []byte, r request, leaf ssh.PublicKey, caFingerprint string, now uint64) (*ssh.Certificate, error) {
	cert, err := verifyCertificate(body, r, leaf, caFingerprint)
	if err != nil {
		return nil, err
	}
	if now < cert.ValidAfter || now >= cert.ValidBefore {
		return nil, errors.New("certificate is outside its validity window")
	}
	return cert, nil
}
func sshArgs(h host, r request, keyFile, knownHosts string, command []string) []string {
	args := []string{"-F", "none", "-i", keyFile}
	for _, option := range sshConnectionOptions(r.HostID, knownHosts) {
		args = append(args, "-o", option)
	}
	args = append(args, "-p", strconv.Itoa(h.Port), "-l", r.Account, "--", h.Address)
	return append(args, command...)
}

func sshConnectionOptions(hostID, knownHosts string) []string {
	return []string{
		"CertificateFile=none", "IdentitiesOnly=yes", "IdentityAgent=none",
		"PreferredAuthentications=publickey", "PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com",
		"BatchMode=yes", "ControlMaster=no", "ControlPath=none", "AddressFamily=inet",
		"HostKeyAlias=" + hostID, "UserKnownHostsFile=" + knownHosts, "GlobalKnownHostsFile=none",
		"StrictHostKeyChecking=yes", "CheckHostIP=no",
	}
}
