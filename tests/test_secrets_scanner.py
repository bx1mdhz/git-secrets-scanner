#!/usr/bin/env python3
"""Tests for Git Secrets Scanner v1. All deterministic, offline.
Demo secrets are FAKE example values, never real credentials."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import db as dbmod  # noqa: E402
import secrets_scanner  # noqa: E402


def test_aws_key_detected():
    findings = secrets_scanner.scan_text(
        'KEY = "AKIAIOSFODNN7EXAMPLE"\n', "config.py")
    assert any(f["type"] == "AWS access key" and f["severity"] == "HIGH"
               for f in findings)


def test_github_token_detected():
    findings = secrets_scanner.scan_text(
        'TOKEN = "ghp_1234567890abcdefghij1234567890abcd"\n', "x.py")
    assert any(f["type"] == "GitHub personal access token" for f in findings)


def test_private_key_detected():
    findings = secrets_scanner.scan_text(
        "-----BEGIN RSA PRIVATE KEY-----\n", "key.pem")
    assert any(f["type"] == "Private key" for f in findings)


def test_hardcoded_password_detected():
    findings = secrets_scanner.scan_text(
        'password = "hunter2secret"\n', "settings.py")
    assert any(f["type"] == "Hardcoded password" for f in findings)


def test_clean_file_is_clean():
    findings = secrets_scanner.scan_text(
        'print("hello")\nNAME = "shop"\n', "app.py")
    assert findings == []


def test_match_is_redacted():
    findings = secrets_scanner.scan_text(
        'KEY = "AKIAIOSFODNN7EXAMPLE"\n', "config.py")
    match = findings[0]["match"]
    assert "AKIAIOSFODNN7EXAMPLE" not in match
    assert "***" in match
    assert match.startswith("AKIA")


def test_high_entropy_string_flagged():
    token = "aB3dE5gH7jK9mN2pQ4rS6tU8vW0xY1zA3bC5dE7f"
    findings = secrets_scanner.scan_text(f'X = "{token}"\n', "x.py")
    assert any(f["type"].startswith("High-entropy") for f in findings)


def test_low_entropy_string_not_flagged():
    findings = secrets_scanner.scan_text(
        'X = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n', "x.py")
    assert not any(f["type"].startswith("High-entropy") for f in findings)


def test_demo_repo_is_dirty():
    r = secrets_scanner.scan_demo()
    assert r["score"] < 40
    assert r["grade"] == "F"
    assert len(r["findings"]) >= 5
    assert r["high"] >= 4
    types = {f["type"] for f in r["findings"]}
    assert "AWS access key" in types
    assert "Private key" in types


def test_scan_skips_git_and_venv(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "leak.py").write_text('K = "AKIAIOSFODNN7EXAMPLE"\n')
    (tmp_path / "ok.py").write_text('print("clean")\n')
    r = secrets_scanner.scan_path(tmp_path)
    assert r["score"] == 100
    assert r["files_scanned"] == 1


def test_missing_folder():
    r = secrets_scanner.scan_path("/nonexistent/folder/xyz")
    assert r["score"] == 0
    assert r["verdict"] == "Folder not found"


def test_report_markdown_redacted():
    r = secrets_scanner.scan_demo()
    md = secrets_scanner.render_report_markdown(r)
    assert "AKIAIOSFODNN7EXAMPLE" not in md
    assert "ghp_1234567890abcdefghij1234567890abcd" not in md
    assert "How to fix" in md


def test_db_round_trip(tmp_path):
    path = tmp_path / "test.db"
    r = secrets_scanner.scan_demo()
    sid = dbmod.save_scan(r, path=path)
    got = dbmod.get_scan(sid, path=path)
    assert got["score"] == r["score"]
    assert len(got["findings"]) == len(r["findings"])
    assert dbmod.stats(path=path)["total"] == 1


def test_grade_boundaries():
    assert secrets_scanner.grade_for(90) == "A"
    assert secrets_scanner.grade_for(75) == "B"
    assert secrets_scanner.grade_for(60) == "C"
    assert secrets_scanner.grade_for(40) == "D"
    assert secrets_scanner.grade_for(0) == "F"
