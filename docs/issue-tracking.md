# Issue tracking

Open work lives in `issues/`, one Markdown file per item. Design and reference documentation describe current
behavior; implementation plans, missing validation and deferred work belong here.
The tracker follows the file-based model used by `pearce_home_money`.

## Filenames

```text
NNNN-<type>-<importance>-<state>-<slug>.md
```

- Type: `feature`, `story`, or `bug`.
- Importance: `low`, `med`, or `high`.
- State: `new`, `in-progress`, `paused`, or `closed`.
- Slug: a short description in kebab case.

The filename is authoritative. Do not repeat type, importance or state in the
body. Use `git mv` for transitions of tracked files and update links when a name
changes. Reference stable issue numbers in prose and dependencies.

Use `paused` for open work the operator has explicitly put on hold. Keep its
acceptance criteria and importance, and exclude it from the active roadmap
until the operator resumes it. Update affected issue filenames when pausing
or resuming an entire feature.

## IDs and dependencies

`issues/NEXT_ID` contains the next unused four-digit number. Allocate that number
and increment the file together. IDs start at `0001`, are never reused and are
never inferred from the surviving files; closed items may have been pruned.
`git log -- 'issues/NNNN-*'` recovers the history of a pruned item.

`Depends on: #0001, #0002` records prerequisites by number, never filename. A
feature is a capability umbrella; its independently deliverable stories depend
on its number. Feature membership is not a prerequisite for starting a story;
other story/bug prerequisites must finish first. Dependencies must be acyclic.
The tracker index in [issues/README.md](../issues/README.md) gives the current
priority order. Issue filenames remain authoritative for state.

## Types and importance

A **feature** owns a capability's acceptance and closes when its stories finish.
A **story** is an independently implementable enhancement or verification task.
A **bug** records existing incorrect behavior with evidence, rather than a
capability that does not exist yet.

Importance reflects consequence, not effort or a release gate:

- `high`: unauthorized access, secret disclosure, silent state loss/corruption,
  or work essential to a core workflow.
- `med`: a material gap with a bounded impact.
- `low`: optional checks, diagnostics, polish or a documented low-impact limit.

Prioritize security/data-loss defects, then high items, then dependent stories,
then related medium/low work. Optional checks stay optional until an explicit
operator decision changes their priority.

## Issue body

```markdown
# NNNN — One-line title

**Found:** report, review or run that established the work
**Affects:** component or files
**Depends on:** #NNNN  (omit when there are no dependencies)

## What happens
The current gap or incorrect behavior, with evidence.

## Why it matters
The practical consequence.

## What would close this
Observable acceptance criteria, not an implementation diary.
```

Add an Outcome or Decision section only on closure. Keep provider tokens,
private keys, secret values and private deployment details out of issues.

## Closing and pruning

A bug's file is deleted in the same commit that fixes it or closes it by decision;
record the outcome and issue number in that commit and update enduring contracts
in `docs/`. Features/stories first move to `closed`, then are pruned during a
cleanup after their lasting decisions are in the engineering docs. The tracker
holds open work, not a permanent archive of completion reports. IDs remain reserved.
