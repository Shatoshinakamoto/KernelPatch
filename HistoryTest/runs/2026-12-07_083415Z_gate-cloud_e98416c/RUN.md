# Cloud build gate (default stages) on main

- **Run id:** `2026-12-07_083415Z_gate-cloud_e98416c`
- **Area:** gate-cloud
- **Commit:** `e98416c`
- **Date (UTC):** 2026-12-07T08:34:15+00:00
- **Where:** Claude cloud container, Ubuntu 24.04, 4 vCPU, no KVM
- **Verdict:** **fail**

## What was tested and why
Pheonix asked for a cloud validation run of main. Default build-gate stages: lint, userspace, addons, lsm-headers (Ubuntu 6.8 headers only), tests (as root, so ROOT-ONLY parts run), package.

## How
`bash ci/build-gate.sh --record /tmp/gate-record.txt` (exit code 1).

## Results
1 ok, 40 not ok, 0 skipped (TAP lines in logs/stdout.log).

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
- `not ok 3 - stage-userspace builds the userspace`
- `not ok 6 - stage has usr/bin/secure-sudo-otp`
- `not ok 7 - stage has usr/bin/secure-sudo-pheonixbox`
- `not ok 13 - stage has usr/libexec/secure-sudo/oscap-results.py`
- `not ok 14 - stage has usr/libexec/secure-sudo/cis-nftables.sh`
- `not ok 16 - stage has usr/libexec/secure-sudo/secure-sudo-attest`
- `not ok 17 - stage has usr/libexec/secure-sudo/attest-report.sh`
- `not ok 18 - stage has usr/bin/secure-sudo-attest-verify`
- `not ok 19 - stage has usr/share/secure-sudo/defaults/secure-sudo.conf`
- `not ok 20 - stage has .secure-sudo-stage`
- `not ok 24 - preflight userspace --prebuilt accepts a stage directory`
- `not ok 40 - userspace --prebuilt installs into the root`
- `not ok 41 - the manifest exists and is private`
- `not ok 42 - every staged file is in the manifest (got '', want '10')`
- `not ok 43 - manifest hashes match the installed files`
- `not ok 44 - the CLI is the new one`
- `not ok 45 - the foreign file it replaced was backed up`
- `not ok 46 - ... and recorded as such`
- `not ok 47 - configs created and recorded as C`
- `not ok 48 - directories it created are recorded`
- `not ok 50 - modes come from the stage`
- `not ok 53 - the guidance points at docs/RECOVERY.md`
- `not ok 54 - verify passes after install`
- `not ok 55 - verify fails on a changed file and names it`
- `not ok 56 - reinstall (upgrade) succeeds`
- `not ok 58 - upgrade keeps the administrator's admin_gid`
- `not ok 59 - ... and says the detected groups differ`
- `not ok 61 - a changed obsolete file is kept`
- `not ok 63 - uninstall refuses while PAM uses the modules`
- `not ok 64 - ... and shows the line`
- `not ok 66 - ... not even the manifest`
- `not ok 67 - uninstall --remove-pam-lines runs`
- `not ok 68 - the secure_sudo PAM line is gone`
- `not ok 70 - a copy of the old PAM file is kept`
- `not ok 74 - the changed config is kept, with a warning`
- `not ok 75 - a file the admin added is never removed`
- `not ok 76 - a changed installed file is kept`
- `not ok 79 - with things kept, the record stays for a second pass`
- `not ok 80 - uninstall --purge finishes the job`
- `not ok 82 - install then uninstall succeeds`

## Reproduce
From the repository root at commit `e98416c`:

```
bash ci/build-gate.sh --record /tmp/gate-record.txt
```
