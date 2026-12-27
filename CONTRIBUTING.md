# Contributing

Thanks for helping improve Harch Security's open-source work.

## Ground rules

- Contributions are made under the Apache-2.0 license.
- **Every commit on `main` must be signed** (GPG or SSH) and verified — branch
  protection rejects unsigned or unverified commits.
- Security vulnerabilities are never reported in public issues — see SECURITY.md.
- All security tooling in this org targets **authorized engagements only**
  (signed scope, written authorization). Contributions that remove scope or
  authorization checks will not be merged.

## Workflow

1. Fork and create a branch (`feat/my-change`).
2. Run `ruff check .` and `pytest -q` — both must pass.
3. Commit with `git commit -S -m "feat: ..."` (conventional commits).
4. Open a pull request. CI must be green and every commit must show
   **Verified**.

Org-wide contributing guide:
https://github.com/HarchSecurity/.github/blob/main/CONTRIBUTING.md
