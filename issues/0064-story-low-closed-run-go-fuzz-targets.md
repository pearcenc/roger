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

## Outcome

Go 1.27.4. All checked-in wire and SSH certificate seeds passed in 2.75s.
The timed run used five seconds per target and two workers. Elapsed times
include Go build or cache overhead. All targets passed both times.

| Target | First run seconds | First run executions | New inputs | Repeat executions |
| --- | ---: | ---: | ---: | ---: |
| FuzzDecoder | 8.21 | 488,320 | 1 | 498,536 |
| FuzzSourceAddresses | 6.28 | 480,242 | 29 | 418,160 |
| FuzzApplicationSignature | 5.29 | 485,658 | 18 | 411,808 |
| FuzzAWSIntent | 5.84 | 109,941 | 99 | 128,578 |
| FuzzCertificate | 8.17 | 263,937 | 5 | 410,677 |
| FuzzCertificateText | 6.35 | 404,940 | 10 | 580,224 |

Total wall time was 40.31s and 34.25s. The repeat reused the local corpus and
added 63 interesting inputs. The seed-only run was faster and timed fuzzing
expanded the corpus each time. Counts varied between runs. Keep timed fuzzing
optional locally or on a schedule.
