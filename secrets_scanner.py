#!/usr/bin/env python3
"""Git / code secrets scanner — scan YOUR OWN code for leaked secrets.

Defensive / legal only. Scans a local folder (your own repo) for accidentally
committed secrets: API keys, tokens, private keys, passwords in config files
and high-entropy strings. Read-only: it never changes a file, never sends
anything anywhere, and findings are REDACTED (only the first/last few
characters are shown). No exploit code.
"""
import math
import re
from pathlib import Path

# ------------------------------------------------------------------ patterns
# (pattern, label, severity). All values shown in reports are redacted.
PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "AWS access key", "HIGH"),
    (r"ghp_[A-Za-z0-9]{20,}", "GitHub personal access token", "HIGH"),
    (r"gho_[A-Za-z0-9]{20,}", "GitHub OAuth token", "HIGH"),
    (r"github_pat_[A-Za-z0-9_]{20,}", "GitHub fine-grained token", "HIGH"),
    (r"glpat-[A-Za-z0-9_\-]{15,}", "GitLab personal access token", "HIGH"),
    (r"xox[baprs]-[A-Za-z0-9\-]{10,}", "Slack token", "HIGH"),
    (r"sk-live-[A-Za-z0-9]{10,}", "Stripe live secret key", "HIGH"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key", "HIGH"),
    (r"(?i)(?:aws_secret_access_key|aws_secret)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})",
     "AWS secret key", "HIGH"),
    (r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{4,}['\"]",
     "Hardcoded password", "HIGH"),
    (r"(?i)(?:api[_-]?key|apikey|secret|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]",
     "Hardcoded API key / secret", "MEDIUM"),
    (r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
     "JSON Web Token (JWT)", "MEDIUM"),
    (r"(?i)mongodb(?:\+srv)?://[^\s\"']+:[^\s\"']+@[^\s\"']+",
     "Database connection string with password", "HIGH"),
    (r"(?i)(?:smtp|mail)[_-]?pass(?:word)?\s*[:=]\s*['\"][^'\"]+['\"]",
     "SMTP / mail password", "MEDIUM"),
]

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules",
             ".pytest_cache", "dist", "build", ".idea", ".vscode"}
SKIP_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip",
                   ".exe", ".dll", ".so", ".db", ".sqlite3", ".woff", ".woff2",
                   ".ttf", ".eot", ".mp3", ".mp4", ".pyc"}
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 5000


def redact(match_text: str) -> str:
    """Show only the first 4 and last 2 characters of a secret."""
    if len(match_text) <= 8:
        return match_text[:2] + "***"
    return match_text[:4] + "***" + match_text[-2:]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for c in counts.values():
        p = c / len(text)
        entropy -= p * math.log2(p)
    return entropy


def is_text_file(path: Path) -> bool:
    if path.suffix.lower() in SKIP_EXTENSIONS:
        return False
    try:
        with open(path, "rb") as fh:
            chunk = fh.read(8192)
        return b"\x00" not in chunk
    except OSError:
        return False


def scan_text(text: str, rel_path: str) -> list:
    """Scan one file's text. Returns findings (redacted)."""
    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        matched_raw = []
        for pattern, label, severity in PATTERNS:
            m = re.search(pattern, line)
            if m:
                matched_raw.append(m.group(0))
                shown = m.group(0)
                if m.lastindex:
                    shown = m.group(0)[:40] + "..." if len(m.group(0)) > 40 else m.group(0)
                findings.append({
                    "file": rel_path, "line": lineno, "type": label,
                    "severity": severity, "match": redact(shown),
                })
        # High-entropy string detection (possible random token)
        for token in re.findall(r"[A-Za-z0-9_\-+/=]{32,}", line):
            if any(token in raw for raw in matched_raw):
                continue  # already reported by a specific pattern
            if shannon_entropy(token) > 4.5:
                findings.append({
                    "file": rel_path, "line": lineno,
                    "type": "High-entropy string (possible secret)",
                    "severity": "LOW", "match": redact(token),
                })
    return findings


def scan_path(root, allowlist=None) -> dict:
    """Scan a folder recursively. Returns a result dict with score 0-100
    (100 = no secrets found)."""
    root = Path(root)
    allowlist = set(allowlist or [])
    findings, files_scanned, skipped = [], 0, 0
    if not root.exists():
        return {"path": str(root), "score": 0, "grade": "F",
                "verdict": "Folder not found", "findings": [],
                "files_scanned": 0, "skipped": 0}
    for path in sorted(root.rglob("*")):
        if files_scanned + skipped >= MAX_FILES:
            break
        if path.is_dir():
            if path.name in SKIP_DIRS:
                skipped += 1
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            skipped += 1
            continue
        if path.name in allowlist:
            skipped += 1
            continue
        if not is_text_file(path):
            skipped += 1
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            skipped += 1
            continue
        files_scanned += 1
        rel = str(path.relative_to(root))
        findings.extend(scan_text(text, rel))

    high = sum(1 for f in findings if f["severity"] == "HIGH")
    medium = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")
    score = max(0, 100 - 25 * high - 10 * medium - 3 * low)
    grade = ("A" if score >= 90 else "B" if score >= 75 else "C"
             if score >= 60 else "D" if score >= 40 else "F")
    verdict = ("Clean — no secrets found" if not findings else
               f"{len(findings)} possible secret(s) found — remove them now")
    return {"path": str(root), "score": score, "grade": grade,
            "verdict": verdict, "findings": findings,
            "files_scanned": files_scanned, "skipped": skipped,
            "high": high, "medium": medium, "low": low}


def scan_demo() -> dict:
    return scan_path(Path(__file__).parent / "demo_data" / "demo_repo")


def grade_for(score: int) -> str:
    return ("A" if score >= 90 else "B" if score >= 75 else "C"
            if score >= 60 else "D" if score >= 40 else "F")


def render_report_markdown(result: dict) -> str:
    lines = [
        "# Git Secrets Scan Report",
        "",
        f"- **Folder:** `{result['path']}`",
        f"- **Files scanned:** {result['files_scanned']} (skipped {result['skipped']})",
        f"- **Findings:** {len(result['findings'])} "
        f"(HIGH {result.get('high', 0)}, MEDIUM {result.get('medium', 0)}, LOW {result.get('low', 0)})",
        f"- **Score:** {result['score']}/100 (grade {result['grade']})",
        f"- **Verdict:** {result['verdict']}",
        "",
    ]
    if result["findings"]:
        lines += ["## Findings (values redacted)", "",
                  "| File | Line | Type | Severity | Match |",
                  "|---|---|---|---|---|"]
        for f in result["findings"]:
            lines.append(f"| {f['file']} | {f['line']} | {f['type']} | "
                         f"{f['severity']} | `{f['match']}` |")
        lines += ["",
                  "## How to fix",
                  "",
                  "1. **Remove the secret from the code** — move it to an environment variable or a secret manager.",
                  "2. **Revoke the leaked secret** — a secret that was committed must be treated as compromised: rotate it.",
                  "3. **Purge it from git history** — `git filter-repo` or BFG (deleting the file alone does not remove it from history).",
                  "4. Add a `.gitignore` entry and a pre-commit hook so it never happens again."]
    else:
        lines += ["No secrets found. Keep it that way — never commit real keys.",
                  "",
                  "Tip: add a pre-commit check so secrets are caught before they are committed."]
    return "\n".join(lines)
