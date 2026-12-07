# Cloud build gate rerun with full build deps

- **Run id:** `2026-12-07_083854Z_gate-cloud_e98416c`
- **Area:** gate-cloud
- **Commit:** `e98416c`
- **Date (UTC):** 2026-12-07T08:38:54+00:00
- **Where:** Claude cloud container, Ubuntu 24.04, 4 vCPU, no KVM, as root
- **Verdict:** **fail**

## What was tested and why
Rerun of the default build-gate stages after installing libqrencode-dev and libtss2-dev, which run 2026-12-07_083415Z lacked (its userspace and install-test failures were missing container packages, not code).

## How
`bash ci/build-gate.sh --record /tmp/gate-record2.txt` (exit code 1).

## Results
2 ok, 3 not ok, 0 skipped (TAP lines in logs/stdout.log).

## Failures
- `not ok - 2026-11-27_091559Z_modprobe_a5f2f77: RUN.md changed after the run was sealed`
- `not ok - 2026-11-27_091559Z_modprobe_a5f2f77: command.txt changed after the run was sealed`
- `not ok - 2026-11-27_091559Z_modprobe_a5f2f77: environment.md changed after the run was sealed`
- `not ok - 2026-11-27_091559Z_modprobe_a5f2f77: logs/stderr.log changed after the run was sealed`
- `not ok - 2026-11-27_091559Z_modprobe_a5f2f77: results/tap-summary.txt changed after the run was sealed`
- `not ok - 2026-11-27_091614Z_modprobe_a5f2f77: manifest chain broken (previous run '2026-11-27_091559Z_modprobe_a5f2f77')`
- `not ok - 2026-11-27_091614Z_modprobe_a5f2f77: RUN.md changed after the run was sealed`
- `not ok - 2026-11-27_091614Z_modprobe_a5f2f77: command.txt changed after the run was sealed`
- `not ok - 2026-11-27_091614Z_modprobe_a5f2f77: environment.md changed after the run was sealed`
- `not ok - 2026-11-27_091614Z_modprobe_a5f2f77: logs/stderr.log changed after the run was sealed`
- `not ok - 2026-11-27_091614Z_modprobe_a5f2f77: results/tap-summary.txt changed after the run was sealed`
- `not ok - 2026-11-27_091828Z_modprobe_a5f2f77: manifest chain broken (previous run '2026-11-27_091614Z_modprobe_a5f2f77')`
- `not ok - 2026-11-27_091828Z_modprobe_a5f2f77: RUN.md changed after the run was sealed`
- `not ok - 2026-11-27_091828Z_modprobe_a5f2f77: command.txt changed after the run was sealed`
- `not ok - 2026-11-27_091828Z_modprobe_a5f2f77: environment.md changed after the run was sealed`
- `not ok - 2026-11-27_091828Z_modprobe_a5f2f77: logs/stderr.log changed after the run was sealed`
- `not ok - 2026-11-27_091828Z_modprobe_a5f2f77: results/tap-summary.txt changed after the run was sealed`
- `not ok - 2026-11-27_092117Z_modprobe_a5f2f77: manifest chain broken (previous run '2026-11-27_091828Z_modprobe_a5f2f77')`
- `not ok - 2026-11-27_092117Z_modprobe_a5f2f77: RUN.md changed after the run was sealed`
- `not ok - 2026-11-27_092117Z_modprobe_a5f2f77: command.txt changed after the run was sealed`
- `not ok - 2026-11-27_092117Z_modprobe_a5f2f77: environment.md changed after the run was sealed`
- `not ok - 2026-11-27_092237Z_modprobe_a5f2f77: manifest chain broken (previous run '2026-11-27_092117Z_modprobe_a5f2f77')`
- `not ok - 2026-11-27_092237Z_modprobe_a5f2f77: RUN.md changed after the run was sealed`
- `not ok - 2026-11-27_092237Z_modprobe_a5f2f77: command.txt changed after the run was sealed`
- `not ok - 2026-11-27_092237Z_modprobe_a5f2f77: environment.md changed after the run was sealed`
- `not ok 52 - quar: without zip falls back to tar.gz (got '127', want '0')`
- `not ok 54 - quar: tar fallback removed the original`
- `not ok 10 - no SPDX line: install/ubuntu-modprobe.sh tests/install/gen-gpg.sh tests/install/repro-all.sh tests/install/repro-fail7-16.sh tests/install/repro-test4.sh tests/install/ts16.sh`

## Reproduce
From the repository root at commit `e98416c`:

```
bash ci/build-gate.sh --record /tmp/gate-record2.txt
```
