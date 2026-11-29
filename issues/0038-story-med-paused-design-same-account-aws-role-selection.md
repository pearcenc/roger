# 0038 — Design same-account AWS role selection in one Roger profile

**Found:** Operator request to support multiple roles within one account
**Affects:** AWS Roles Anywhere design, profile and request contracts, requester grants and phone review
**Depends on:** #0012

## What happens

A Roger profile pins a single role ARN. Requesters select the profile, and
the phone uses that role when creating an AWS session. AWS Roles Anywhere
supports a profile that permits multiple IAM roles in the same account.

## Why it matters

Operators should be able to group related roles under one accepted profile
while keeping each requester grant, approval and issued session scoped to an
explicit role.

## What would close this

- Define a Roger profile with a nonempty, deduplicated set of role ARNs.
  Require every role to be in the same account as the AWS profile and trust
  anchor. Specify canonical encoding, revision changes and how existing
  single-role profiles and grants carry forward without widening access.
- Define how the CLI selects one exact ARN and binds it to the signed request.
  Require the phone to show the account and role for approval, recheck that
  the role is in the accepted revision and permitted by the active requester’s
  grant, call CreateSession for that role, and verify the returned role
  before releasing credentials.
- Describe the shared phone identity and AWS session policy. Define what
  changes when roles share an identity, and how operators preserve isolation
  where separate trust anchors or session policies are required.
- Specify test cases for cross-account roles, duplicate roles, ungranted
  selections, role substitution, role removal after review, and AWS returning
  a different role. Capture the proposed contracts in the
  [AWS design](../docs/design/aws-roles-anywhere.md) while keeping the
  [current request reference](../docs/reference/aws-requests.md) accurate.
