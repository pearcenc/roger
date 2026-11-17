# 0013 — Deliver signed AWS profile proposals through the broker

**Found:** AWS feature integration after signed CLI export and phone paste intake
**Affects:** Go broker/store/API/requester CLI, RogerCore trust archive, iOS broker client and AWS Settings
**Depends on:** #0012

## What happens

Signed CLI proposals previously required file export and phone paste. Broker
queue routing and durable local handled IDs were missing. Reapplying acceptance
after a lost acknowledgment could clear grants approved after initial acceptance.

## Why it matters

Broker delivery must preserve independent phone trust and immutable local
configuration decisions. Configuration approval grants no requester access,
enrolls no AWS keys and issues no credentials.

## What would close this

- Authenticate strict proposal create/list/status/decision routes, bind the author
  to current approved enrollment and route only to its active approving phone.
- Persist immutable signed content and decisions through a forward-only database
  migration, with bounded admission/retention and terminal expiry.
- Atomically save phone profile acceptance and the handled proposal decision;
  retries/restarts resend decisions without applying configuration again.
- Add explicit flags-only CLI submission/status while preserving offline export.
- Cover isolation, forgery, expiry, concurrent decisions, migration, restart,
  uncertain local saves and broker process faults with synthetic tests.
- Document current behavior and keep physical-device observations under #0012.

## Outcome

Implemented authenticated broker proposal delivery, schema v7, explicit Settings
queue refresh/review/accept/deny and archive v2 migration with atomic handled IDs.
CLI supports `--submit`, `submit-profile --file` and `profile-status --id`.
Duplicate acceptance preserves subsequently approved grants, including after
restart or a lost acknowledgment. Current contracts and limits are in the
[AWS specification](../docs/spec/07-aws-intent.md#broker-proposal-delivery-and-durable-phone-decisions).

Validation: full Go CI (race/fault/static/vulnerability/cross-build checks), full
Swift CI (including unsigned iPhone release, fixtures and signing harness), and
documentation checks. Physical Settings/device-lock/backup behavior remains
unobserved under #0012. No AWS, running broker, signing inputs or installed app
was changed.
