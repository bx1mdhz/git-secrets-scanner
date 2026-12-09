# Git Secrets Scanner v1

**You pushed an API key to GitHub. This tool finds it before a stranger does.**

A defensive Python tool that scans **your own code** for accidentally
committed secrets: AWS keys, GitHub / GitLab / Slack tokens, Stripe keys,
private keys, hardcoded passwords, database connection strings, JWTs and
high-entropy strings. Read-only — it never changes a file and never sends
anything anywhere. All findings are **redacted** (only the first/last few
characters are shown).

![KADIM Mohamed signature](static/signature.svg)

BY: KADIM Mohamed

> ⚠️ **Legal warning — read this first.**
> Scan **your own code only**. A leaked secret that was ever committed must
> be treated as compromised: **revoke / rotate it** — deleting the file does
> not remove it from git history. This tool contains no exploit code and has
> no attack features. The demo repo contains only FAKE example secrets.

## What it detects

| Finding | Severity | Score impact |
|---|---|---|
| AWS key, GitHub/GitLab/Slack token, Stripe live key, private key, hardcoded password, DB string with password | HIGH | −25 each |
| Generic API key / secret, JWT, SMTP password | MEDIUM | −10 each |
| High-entropy string (possible random token) | LOW | −3 each |

Score 0–100 (100 = clean). Skips `.git`, `.venv`, `node_modules`, images
and other binary files.

## Run it

```bash
cd git-secrets-scanner
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

Enter a folder path on your machine, or click **Try the demo repo** — a
bundled fake project with fake secrets. Past scans are saved in SQLite
(`secrets_scans.db`) and each one has a downloadable Markdown report.

## CLI

```bash
python secrets_tool.py /path/to/my-project
python secrets_tool.py --demo
python secrets_tool.py --report /path/to/my-project   # also writes secrets-report.md
```

## If a secret is found

1. **Remove it from the code** — move it to an environment variable or a secret manager.
2. **Revoke it** — rotate the key / token / password.
3. **Purge it from git history** — `git filter-repo` or BFG.
4. Add a `.gitignore` entry and a pre-commit hook so it never happens again.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

14 tests, all offline and deterministic.
