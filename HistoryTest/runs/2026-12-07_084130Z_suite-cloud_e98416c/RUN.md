# All host test suites (tests/run-all.sh) as root

- **Run id:** `2026-12-07_084130Z_suite-cloud_e98416c`
- **Area:** suite-cloud
- **Commit:** `e98416c`
- **Date (UTC):** 2026-12-07T08:41:30+00:00
- **Where:** Claude cloud container, Ubuntu 24.04, 4 vCPU, no KVM, as root
- **Verdict:** **fail**

## What was tested and why
Full per-check TAP of every host suite, for pass/fail counts. Run as root in the container so ROOT-ONLY checks (pam_unix in a mount namespace, nft in netns) execute.

## How
`bash tests/run-all.sh` (exit code 1).

## Results
1369 ok, 3 not ok, 8 skipped (TAP lines in logs/stdout.log).

## Failures
- `not ok 52 - quar: without zip falls back to tar.gz (got '127', want '0')`
- `not ok 54 - quar: tar fallback removed the original`
- `not ok 10 - no SPDX line: install/ubuntu-modprobe.sh tests/install/gen-gpg.sh tests/install/repro-all.sh tests/install/repro-fail7-16.sh tests/install/repro-test4.sh tests/install/ts16.sh`

## Reproduce
From the repository root at commit `e98416c`:

```
bash tests/run-all.sh
```
