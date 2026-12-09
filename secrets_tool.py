#!/usr/bin/env python3
"""CLI for Git Secrets Scanner (your OWN code only).

Usage:
    python secrets_tool.py PATH            scan a local folder
    python secrets_tool.py --demo          scan the bundled demo repo
    python secrets_tool.py --report PATH   scan and write secrets-report.md

Read-only: files are never changed, nothing is sent anywhere,
findings are redacted.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import db as dbmod  # noqa: E402
import secrets_scanner  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Scan YOUR OWN code for accidentally committed secrets.")
    parser.add_argument("path", nargs="?", help="Folder to scan")
    parser.add_argument("--demo", action="store_true",
                        help="Scan the bundled demo repo")
    parser.add_argument("--report", metavar="PATH",
                        help="Scan PATH and write a Markdown report")
    args = parser.parse_args(argv)

    targets = []
    if args.demo:
        targets.append(secrets_scanner.scan_demo())
    if args.report:
        targets.append(secrets_scanner.scan_path(args.report))
    if args.path:
        targets.append(secrets_scanner.scan_path(args.path))
    if not targets:
        parser.print_help()
        return 1

    for result in targets:
        scan_id = dbmod.save_scan(result)
        print(f"{result['path']}: {result['score']}/100 "
              f"(grade {result['grade']}) — {result['verdict']}  [saved #{scan_id}]")
        print(f"  files scanned: {result['files_scanned']} | "
              f"HIGH {result['high']} MEDIUM {result['medium']} LOW {result['low']}")
        for f in result["findings"][:20]:
            print(f"  [{f['severity']}] {f['file']}:{f['line']} {f['type']} — `{f['match']}`")
        if len(result["findings"]) > 20:
            print(f"  ... and {len(result['findings']) - 20} more (see report)")
        if args.report:
            out = Path("secrets-report.md")
            out.write_text(secrets_scanner.render_report_markdown(result),
                           encoding="utf-8")
            print(f"  report written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
