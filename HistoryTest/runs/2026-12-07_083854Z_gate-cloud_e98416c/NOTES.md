# Notes (append-only)

## 2026-12-07T08:52:18+00:00 - note

Cause analysis: lint FAIL is real (SC2046 install/ubuntu-modprobe.sh:240; 2026-11-27 modprobe runs edited after sealing, chain broken). Test failures: test-licenses #10 is real (6 files from PR #70 lack SPDX lines). test-helpers quar #52/#54 are a container artifact (rm-guard wrapper first on PATH, grep exported as a shell function); clean-PATH rerun 2026-12-07_084332Z_suite-cloud-cleanenv_e98416c passes 56/56.
