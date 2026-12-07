# gitleaks over full history and working tree

- **Run id:** `2026-12-07_084358Z_secrets-gitleaks_e98416c`
- **Area:** secrets-gitleaks
- **Commit:** `e98416c`
- **Date (UTC):** 2026-12-07T08:43:58+00:00
- **Where:** Claude cloud container, gitleaks 8.30.0 (release tarball SHA-256 checked against the published checksums)
- **Verdict:** **fail**

## What was tested and why
Secret scan required by CLAUDE.MD section 3/9 (CWE-798, CWE-532). Scans every commit of the public repo and the checkout, findings redacted.

## How
`bash /tmp/kpchecks/leaks.sh /home/<user>/kp` (exit code 1).

## Results
0 ok, 0 not ok, 0 skipped (TAP lines in logs/stdout.log).

## Failures
None.

## Reproduce
From the repository root at commit `e98416c`:

```
bash /tmp/kpchecks/leaks.sh /home/<user>/kp
```
