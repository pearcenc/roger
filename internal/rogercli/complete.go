package rogercli

import (
	"bytes"
	"errors"
	"strconv"

	"golang.org/x/crypto/ssh"
)

func checkCertificate(body []byte, r request, leaf ssh.PublicKey, now uint64) (*ssh.Certificate, error) {
	if len(body) > 8192 {
		return nil, errInvalid
	}
	key, _, _, rest, err := ssh.ParseAuthorizedKey(body)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("certificate cannot be parsed")
	}
	cert, ok := key.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return nil, errors.New("not a user certificate")
	}
	if !bytes.Equal(cert.Key.Marshal(), leaf.Marshal()) {
		return nil, errors.New("certificate leaf does not match request")
	}
	if cert.KeyId != "roger:"+r.RequestID {
		return nil, errors.New("certificate request ID does not match")
	}
	if now < cert.ValidAfter || now >= cert.ValidBefore {
		return nil, errors.New("certificate is outside its validity window")
	}
	// Deliberately no CA key or CA signature verification: sshd owns that trust.
	return cert, nil
}
func sshArgs(h host, r request, keyFile, knownHosts string, command []string) []string {
	args := []string{"-F", "none", "-i", keyFile, "-o", "CertificateFile=none"}
	for _, option := range []string{"IdentitiesOnly=yes", "IdentityAgent=none", "PreferredAuthentications=publickey", "PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com", "BatchMode=yes", "ControlMaster=no", "ControlPath=none", "AddressFamily=inet", "HostKeyAlias=" + r.HostID, "UserKnownHostsFile=" + knownHosts, "GlobalKnownHostsFile=none", "StrictHostKeyChecking=yes", "CheckHostIP=no"} {
		args = append(args, "-o", option)
	}
	args = append(args, "-p", strconv.Itoa(h.Port), "-l", r.Account, "--", h.Address)
	return append(args, command...)
}
