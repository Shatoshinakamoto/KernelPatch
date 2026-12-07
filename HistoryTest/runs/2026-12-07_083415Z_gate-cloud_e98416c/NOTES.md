# Notes (append-only)

## 2026-12-07T08:52:17+00:00 - note

Cause analysis: userspace FAIL and 48 of the 51 test failures came from missing container packages (libqrencode-dev, libtss2-dev), so otp/attest could not build and the install suite had no stage. Rerun 2026-12-07_083854Z_gate-cloud_e98416c with those packages. The lint FAILs (SC2046 in install/ubuntu-modprobe.sh line 240; history_test verify reporting 25 problems in the 2026-11-27 modprobe runs) are real and reproduce there.
