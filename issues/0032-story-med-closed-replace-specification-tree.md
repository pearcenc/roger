# 0032 — Replace the specification tree with current design documentation

**Found:** Operator decision that the request-driven approval cutover ends with the numbered specification tree removed
**Affects:** documentation structure, requirement links, architecture, testing guides and issue references
**Depends on:** #0030, #0031

## What happens

The numbered specification currently mixes exact protocol reference, component
design, security rationale, operating guidance and proposed AWS work in one
directory. During the request-driven approval change it remains the authoritative
description of current code, while the target design lives separately. Keeping
both after the cutover would create parallel sources of truth.

## Why it matters

The finished repository should explain the implemented system by purpose rather
than retain an obsolete pre-cutover specification hierarchy. Exact wire and
security contracts still need durable homes, tests still need stable requirement
references, and paused AWS work must remain clearly distinguished from implemented
behavior.

## What would close this

- After #0030 and #0031 land, move enduring trust, approval, SSH, secret-release,
  AWS and operational rationale into current-state documents under `docs/design/`.
- Move exact protocol, configuration, CLI, limits and audit formats that remain
  normative into focused documents under `docs/reference/`. Preserve requirement
  IDs and reconcile each existing requirement to its new home or explicit
  retirement without reusing IDs. For mixed requirements such as IOS-032,
  carry forward each surviving guarantee and its test references.
- Update `docs/architecture.md` in place or fold it into the design set, leaving
  exactly one current description of each boundary and flow.
- Repair every repository link from README, issues, testing guides, threat-model
  material and source comments. Repair the dated threat report's spec link
  while preserving its historical revision and assessment. Keep physical observations in `docs/testing/`
  and do not turn the migration into a completion archive.
- Fold the accepted request-driven approval proposal into the
  final current-state design/reference documents and remove the proposal.
- Search tracked files for stale paths and unresolved requirement references,
  including plain text in AGENTS.md, scripts, fixtures and source comments.
- Delete the numbered specification tree, including its proposed subdirectory. Run `scripts/check-docs.py`
  and the documentation portions of relevant CI with no broken or stale links.
## Outcome

[Architecture](../docs/architecture.md) links the current designs and exact
reference contracts. The numbered tree and cutover proposal are removed.
Requirement IDs, explicit retirements, historical attribution and validation
references have enduring homes.
