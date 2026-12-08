# Set up AWS Roles Anywhere

Use this optional workflow to release a 15-minute AWS role session to a command. Start with a [paired phone](iphone.md), an [enrolled requester](requester.md), and administrative access to prepare the AWS resources below. Further live validation is paused.

## Prepare AWS

Use your AWS administrative tools to prepare these resources. Keep the trust anchor, profile and role in the same AWS account, and the anchor and profile in the same region.

| Prerequisite | What to prepare |
| --- | --- |
| IAM Identity Center | An operator permission set limited to `rolesanywhere:GetTrustAnchor`, `UpdateTrustAnchor`, `EnableTrustAnchor` and `DisableTrustAnchor` on this one anchor. Record the portal URL, SSO region, account ID and role name. From IAM Identity Center Settings, also obtain the issuer URL, `https://identitycenter.amazonaws.com/ssoins-` followed by 16 hex digits. Sign in on the trusted phone. |
| Dedicated trust anchor | One existing anchor for this phone. Enrollment disables it, **replaces its certificate bundle**, enables it again and verifies the result. |
| Target role | Trust `rolesanywhere.amazonaws.com` with conditions on the anchor ARN, source account and certificate subject OU. Limit the role to what an approved agent may do. |
| Roles Anywhere profile | Permit only the target role and allow 900-second sessions. The role and profile enforce scope. The proposal’s scope description is for the human reviewer. |

## Enroll and verify

1. On the requester, run `roger aws propose-profile --help` for a complete example. Substitute your AWS identifiers, include `--grant REQUESTER_ID` for the requester you intend to authorize, and use `--out proposal.json` to save the signed public profile. Submit that same file with `roger aws submit-profile --file proposal.json`.
2. On the phone, open **Settings → AWS setup and status**. Review the profile and requester grant, stage local keys, and enter the verified Identity Center issuer URL when enrolling the generation. Review the exact trust anchor replacement before approving it. Wait for verified enrollment.
3. The example below assumes the requester that signed the proposal also received the grant. For a different enrolled requester, export the public profile with `jq '.profile' proposal.json > profile.json`, give that requester `profile.json`, and use it with `--profile-file`. On the granted requester, use the AWS CLI for a read-only identity check. Approve on the phone and compare the returned account and role with the ones you selected.

```sh
roger aws exec --profile-file proposal.json --reason "Verify the enrolled AWS role" -- aws sts get-caller-identity
```

See the [AWS command reference](../reference/aws-requests.md) for signing, profile updates and recovery.
