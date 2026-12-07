# Gate lint after merging main (PR #72) into the PR #71 branch

- **Run id:** `2026-12-07_091446Z_gate-lint_3dd3997`
- **Area:** gate-lint
- **Commit:** `3dd3997`
- **Date (UTC):** 2026-12-07T09:14:46+00:00
- **Where:** Claude cloud container, Ubuntu 24.04, env -i
- **Verdict:** **pass**

## What was tested and why
Checks the merged HistoryTest archive (index regenerated, fork of runs from #71 and #72 off the same parent) and the rest of lint before merging PR #71.

## How
`bash ci/build-gate.sh --stages lint --record /tmp/lint.txt` (exit code 0).

## Results
1 ok, 0 not ok, 0 skipped (TAP lines in logs/stdout.log).

## Failures
None.

## Reproduce
From the repository root at commit `3dd3997`:

```
bash ci/build-gate.sh --stages lint --record /tmp/lint.txt
```
