# Security

Roger gates an agent's SSH access, sudo authentication, 1Password values and
(experimentally) AWS sessions behind approval on one iPhone. Roger is
early-stage, self-hosted software for a single operator. **Use it at your own risk.**

## Design limitations

- **SSH.** An approved session can make changes that preserve access after
  the certificate expires, within the target account's permissions. An
  established session can also outlive the certificate.
- **sudo.** An approved sudo window allows any command that sudoers permits.
  A broad policy can let an agent make changes that preserve privileged access
  after the window closes.
- **1Password.** The requester can retain and reuse a released credential
  until it expires or is revoked. Roger leaves post-use rotation and revocation
  to the operator and the service that issued the credential.
  [Secret release design](docs/design/secret-release.md#6-request-and-review)

## Threat model

Read the [threat model](docs/threat-model.md) before you deploy Roger. It maps
how requests and credentials move between the requester, broker, iPhone, and
external services. For each threat, it describes the potential impact, the
controls in place, and any remaining recommendations or uncertainties. The
[data-flow diagram](docs/threat-model-dfd.svg) shows where these components
cross trust boundaries.

The assessment is based on architecture and static code review. Your deployment
determines who can reach the broker, what SSH accounts and sudo policies permit,
and which vaults and roles are available. See the
[assessment limits](docs/threat-model.md#8-limits-of-this-assessment).

- Roger does not restrict who can connect to the broker. Limit the broker's
  HTTPS origin to your phone and requester machines before you pair.
- Released AWS credentials belong to the requester once delivered.

## Supported versions

Only the current `main` branch is supported. There are no releases or
backports yet.

## Reporting a vulnerability

Report privately through this repository's **Security** tab: choose **Report a
vulnerability** to open a private advisory. Do not open a public issue for a
problem that would put a deployment at risk.

Include the revision you tested, the component (phone app, broker, requester
CLI or sudo integration), what an attacker needs to start with, and the steps
to reproduce. Use synthetic data; never send keys, tokens or broker state.

This is a single-maintainer project, so expect a reply in days, not hours.
