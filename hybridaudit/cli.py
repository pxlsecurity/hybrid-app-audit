"""Command line."""

import argparse
import os
import posixpath
import sys

from . import __version__
from .checks import SEVERITIES, analyze
from .container import App, AppError
from .report import summary_counts, to_html, to_json, to_markdown
from .webscan import WebScan

EXTRACT_LIMIT = 500 * 1024 * 1024
EXTRACT_SUFFIXES = (".js", ".mjs", ".html", ".htm", ".json", ".map", ".css", ".bundle", ".jsbundle")


def say(text=""):
    print(text, file=sys.stderr, flush=True)


def extract(app, folder):
    """Copy the web code out of the package so other tools can read it. Paths are kept inside the folder."""
    written = total = 0
    root = os.path.realpath(folder)
    prefix = (app.web_root + "/") if app.web_root else ""
    for name in app.web_files:
        if not name.lower().endswith(EXTRACT_SUFFIXES):
            continue
        relative = posixpath.normpath(name[len(prefix):] if prefix and name.startswith(prefix) else name)
        parts = [p for p in relative.split("/") if p not in ("", ".")]
        if not parts or ".." in parts or relative.startswith("/") or any(":" in p or "\\" in p for p in parts):
            continue
        target = os.path.realpath(os.path.join(root, *parts))
        if not target.startswith(root + os.sep):
            continue
        data = app.read(name)
        total += len(data)
        if total > EXTRACT_LIMIT:
            say("  stopped copying at %d MB" % (EXTRACT_LIMIT // 1048576))
            break
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as handle:
            handle.write(data)
        written += 1
    return written


def scan(args):
    try:
        app = App(args.app)
    except AppError as error:
        raise SystemExit("error: %s" % error)
    web = WebScan(app)
    report = analyze(app, web)
    findings = report.findings()
    name = os.path.basename(os.path.normpath(args.app))
    counts = summary_counts(findings)
    say("hybrid-app-audit %s: %s" % (__version__, name))
    for key, value in report.facts:
        say("  %s: %s" % (key, value))
    say("  findings: " + ", ".join("%d %s" % (counts[s], s) for s in SEVERITIES if counts[s]) if findings else "  no findings")
    if args.json:
        print(to_json(name, report, findings))
    elif args.print:
        print(to_markdown(name, report, findings))
    if not args.no_files:
        os.makedirs(args.output, exist_ok=True)
        for filename, text in (("report.html", to_html(name, report, findings)),
                               ("report.md", to_markdown(name, report, findings)),
                               ("findings.json", to_json(name, report, findings))):
            with open(os.path.join(args.output, filename), "w", encoding="utf-8") as handle:
                handle.write(text)
        say("  written: %s" % os.path.join(args.output, "report.html"))
        if args.extract:
            if app.web_files:
                folder = os.path.join(args.output, "www")
                say("  web code copied: %d files in %s" % (extract(app, folder), folder))
                say("  next: spamap scan %s   (https://github.com/pxlsecurity/spa-endpoint-map)" % folder)
            else:
                say("  no web code to copy")
    if args.fail_on:
        limit = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f["severity"]) <= limit for f in findings):
            return 2
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="hybridaudit",
        description="Review the settings and web code inside a Cordova, Capacitor or Ionic mobile app. "
                    "Reads the file only: nothing is installed, run or sent.")
    parser.add_argument("--version", action="version", version="hybrid-app-audit " + __version__)
    sub = parser.add_subparsers(dest="command")
    p = sub.add_parser("scan", help="read an APK, an IPA, a Windows package, an unpacked app or a project folder")
    p.add_argument("app", help="path to the .apk, .ipa, .msix or .appx file, or to a folder")
    p.add_argument("-o", "--output", default="hybridaudit-out", help="folder for the reports (default: hybridaudit-out)")
    p.add_argument("--extract", action="store_true", help="also copy the app's web code to OUTPUT/www")
    p.add_argument("--print", action="store_true", help="print the Markdown report")
    p.add_argument("--json", action="store_true", help="print the JSON report")
    p.add_argument("--no-files", action="store_true", help="do not write report files")
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit with code 2 if a finding of this severity or higher exists")
    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.print_help()
        return 1
    return scan(args)
