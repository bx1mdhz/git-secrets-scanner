#!/usr/bin/env python3
"""Git Secrets Scanner v1 — Flask web UI.

Defensive / legal only. Scan YOUR OWN code for leaked secrets. Read-only,
nothing is sent anywhere, findings are redacted.
"""
from pathlib import Path

from flask import Flask, redirect, render_template, request, url_for

import db as dbmod
import secrets_scanner

app = Flask(__name__)
app.secret_key = "git-secrets-scanner-local-only-change-me"

BASE = Path(__file__).parent


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", result=None,
                           history=dbmod.list_scans(limit=20),
                           stats=dbmod.stats(), message=None)


@app.route("/scan", methods=["POST"])
def scan():
    if request.form.get("demo"):
        result = secrets_scanner.scan_demo()
        message = "Demo scan — bundled fake repo with fake secrets."
    else:
        path = (request.form.get("path") or "").strip()
        if not path:
            return redirect(url_for("index"))
        result = secrets_scanner.scan_path(path)
        message = None
    scan_id = dbmod.save_scan(result)
    return render_template("index.html", result=result, scan_id=scan_id,
                           history=dbmod.list_scans(limit=20),
                           stats=dbmod.stats(), message=message)


@app.route("/scan/<int:scan_id>", methods=["GET"])
def scan_detail(scan_id):
    result = dbmod.get_scan(scan_id)
    if not result:
        return "Scan not found.", 404
    return render_template("report.html", result=result, scan_id=scan_id)


@app.route("/report/<int:scan_id>", methods=["GET"])
def report(scan_id):
    result = dbmod.get_scan(scan_id)
    if not result:
        return "Scan not found.", 404
    md = secrets_scanner.render_report_markdown(result)
    return md, 200, {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition":
            f"attachment; filename=secrets-scan-{scan_id}.md",
    }


if __name__ == "__main__":
    print("Git Secrets Scanner v1 — http://127.0.0.1:3131")
    print("Your own code only. Read-only scan, findings are redacted.")
    app.run(host="127.0.0.1", port=3131, debug=False)
