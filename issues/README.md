# Open work

Each issue is a Markdown file named
`NNNN-<feature|story|bug>-<low|med|high>-<new|in-progress|closed>-<slug>.md`.
The filename owns type, importance and state; dependencies use permanent numbers.

See [the tracking process](../docs/issue-tracking.md) for allocation, templates,
priorities and closure. `NEXT_ID` is the allocator. Specs and README do not carry
parallel progress lists. Historical work is available through Git.

```sh
ls issues/[0-9]*-new-*
ls issues/[0-9]*-bug-*
rg 'Depends on:.*#0001' issues
```
