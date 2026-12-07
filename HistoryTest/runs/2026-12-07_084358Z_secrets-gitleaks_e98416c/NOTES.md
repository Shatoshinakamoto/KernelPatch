# Notes (append-only)

## 2026-12-07T08:52:18+00:00 - note

Triage: both findings (generic-api-key) are the FNV-1a 64-bit offset basis constant used as a dedup hash seed in temporary/common/ssaddon_log.c and userspace/daemon/secure-sudod.c. Public algorithm constant, not a secret: <redacted> positive. No real secrets in 135 commits or the working tree.
