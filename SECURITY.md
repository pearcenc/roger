# Security

Roger gates an agent's SSH access, sudo authentication, 1Password values and
(experimentally) AWS sessions behind approval on one iPhone. It is a
personal-use project before 1.0.

## Threat model

Read the [threat model](docs/threat-model.md) before you deploy Roger. It
describes the trust boundaries, what Roger protects, what it leaves to the
operator, and the limits of the assessment. The
[data-flow diagram](docs/threat-model-dfd.svg) shows the components.

The points most often missed:

- Approval grants access; it does not limit what the access is used for. An
  approved SSH session or sudo window can do whatever the account or sudoers
  policy allows.
- Roger does not restrict who can connect to the broker. Limit the broker's
  HTTPS origin to your phone and requester machines before you pair.
- Released secrets and AWS credentials belong to the requester once delivered.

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
