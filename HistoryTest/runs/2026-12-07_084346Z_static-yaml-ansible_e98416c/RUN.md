# yamllint, ansible syntax-check and ansible-lint

- **Run id:** `2026-12-07_084346Z_static-yaml-ansible_e98416c`
- **Area:** static-yaml-ansible
- **Commit:** `e98416c`
- **Date (UTC):** 2026-12-07T08:43:46+00:00
- **Where:** Claude cloud container, Ubuntu 24.04
- **Verdict:** **fail**

## What was tested and why
Extra static checks on the Ansible scaffold and YAML that the build gate does not run (CLAUDE.MD 6.6 SAST). yamllint uses default rules with line length 160 and document-start off; ansible-lint uses its default (production) profile, offline.

## How
`bash /tmp/kpchecks/static.sh /home/<user>/kp` (exit code 1).

## Results
0 ok, 0 not ok, 0 skipped (TAP lines in logs/stdout.log).

## Failures
None.

## Reproduce
From the repository root at commit `e98416c`:

```
bash /tmp/kpchecks/static.sh /home/<user>/kp
```
