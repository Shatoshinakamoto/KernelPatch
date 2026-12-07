# In-tree LSM build (lsm-tree stage) against upstream 6.14 from the Ubuntu archive

- **Run id:** `2026-12-07_084456Z_gate-lsm-tree_e98416c`
- **Area:** gate-lsm-tree
- **Commit:** `e98416c`
- **Date (UTC):** 2026-12-07T08:44:56+00:00
- **Where:** Claude cloud container, Ubuntu 24.04, 4 vCPU
- **Verdict:** **pass**

## What was tested and why
Grafts security/secure_sudo into an upstream kernel tree and builds it with KCFLAGS=-Werror for every ci/kconfig variant. kernel.org, Debian and GitHub tarballs are blocked from this container, so the 6.12 LTS target tree could not be fetched; the nearest reachable upstream tree is linux-hwe-6.14 .orig (unpatched, archive_sha256 a6dd4538...911e, verified via apt InRelease + .dsc). This is NOT the 6.12.114 target.

## How
`bash ci/build-gate.sh --stages lsm-tree --kernel-tree /home/<user>/ksrc/src/linux-6.14 --record /tmp/gate-lsm.txt` (exit code 0).

## Results
0 ok, 0 not ok, 0 skipped (TAP lines in logs/stdout.log).

## Failures
None.

## Reproduce
From the repository root at commit `e98416c`:

```
bash ci/build-gate.sh --stages lsm-tree --kernel-tree /home/<user>/ksrc/src/linux-6.14 --record /tmp/gate-lsm.txt
```
