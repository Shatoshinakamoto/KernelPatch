# Rerun of test-helpers with a clean PATH

- **Run id:** `2026-12-07_084332Z_suite-cloud-cleanenv_e98416c`
- **Area:** suite-cloud-cleanenv
- **Commit:** `e98416c`
- **Date (UTC):** 2026-12-07T08:43:32+00:00
- **Where:** Claude cloud container, Ubuntu 24.04, as root, env -i
- **Verdict:** **pass**

## What was tested and why
Run 2026-12-07 suite-cloud failed quar checks 52 and 54 with exit 127. Cause: this cloud container puts an rm-guard wrapper first on PATH and exports a grep shell function, so the test's 'command -v' symlink farm got a self-link for grep and no real rm. This rerun uses env -i with a standard PATH to confirm it is the container, not the code.

## How
`env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 bash tests/run-all.sh test-helpers` (exit code 0).

## Results
56 ok, 0 not ok, 1 skipped (TAP lines in logs/stdout.log).

## Failures
None.

## Reproduce
From the repository root at commit `e98416c`:

```
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8 bash tests/run-all.sh test-helpers
```
