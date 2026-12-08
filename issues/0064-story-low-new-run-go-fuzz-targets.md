# 0064 — Evaluate bounded Go fuzzing

**Found:** Review of potential Roger CI checks\
**Affects:** Go wire and SSH certificate parsers\
**Depends on:** #0061

## What happens

The Go test suite exercises checked-in fuzz seeds. It does not run timed fuzzing sessions.

## What would close this

- Run existing wire and SSH certificate fuzz targets locally with short, recorded time budgets on synthetic inputs. Record targets, elapsed time, execution counts, and whether the runs found new interesting inputs or test failures.
- Compare the additional signal and repeatability with the ordinary seed runs.
- Record the baseline and recommendation using the local trial criteria in #0061.
