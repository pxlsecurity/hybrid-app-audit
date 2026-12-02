"""Markdown, JSON and HTML reports."""

import html
import json

from . import __version__
from .checks import SEVERITIES

METHOD = "Method: the package was opened and its files were read. Nothing was installed, run or sent anywhere."


def summary_counts(findings):
    return {sev: sum(1 for f in findings if f["severity"] == sev) for sev in SEVERITIES}


def to_json(name, report, findings):
    return json.dumps({"tool": "hybrid-app-audit", "version": __version__, "file": name,
                       "facts": dict(report.facts), "summary": summary_counts(findings),
                       "findings": findings, "not_checked": report.not_checked}, indent=2)


def to_markdown(name, report, findings):
    counts = summary_counts(findings)
    out = ["# Hybrid app review", "", "- File: `%s`" % name] + ["- %s: %s" % fact for fact in report.facts]
    out += ["- " + METHOD, "", "## Summary", "", "| Severity | Findings |", "|---|---|"]
    out += ["| %s | %d |" % (sev.capitalize(), counts[sev]) for sev in SEVERITIES] + [""]
    if findings:
        out += ["| ID | Severity | Finding | Places |", "|---|---|---|---|"]
        out += ["| %s | %s | %s | %d |" % (f["id"], f["severity"].capitalize(), f["title"], len(f["items"])) for f in findings]
    else:
        out.append("No findings.")
    out += ["", "## Not checked", ""] + ["- " + note for note in report.not_checked] + [""]
    if findings:
        out += ["## Findings", ""]
    for f in findings:
        out += ["### %s %s" % (f["id"], f["title"]), "", "**Severity:** %s" % f["severity"].capitalize(), "",
                "**Why it matters:** %s" % f["why"], "", "**What to do:** %s" % f["fix"], "",
                "**Where (%d):**" % len(f["items"]), ""] + ["- `%s`" % item.replace("`", "'") for item in f["items"]] + [""]
    return "\n".join(out)


_CSS = """
:root{--bg:#fff;--fg:#16181d;--muted:#5d6470;--line:#d9dde3;--card:#f6f7f9;--critical:#b3261e;--high:#d9622b;
--medium:#b98900;--low:#2f6fb3;--info:#6b7280}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--fg:#e8eaee;--muted:#9aa2ae;--line:#2c313a;--card:#1c1f25;
--critical:#f2675d;--high:#f08a55;--medium:#e0b33a;--low:#6aa7e8;--info:#9aa2ae}}
*{box-sizing:border-box}body{background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,sans-serif;margin:0;
padding:24px 16px}main{max-width:1000px;margin:auto}h1{margin:0 0 6px}h2{margin:32px 0 12px}
.meta{color:var(--muted);margin:0 0 20px}.meta code{color:var(--fg)}
.facts{display:grid;grid-template-columns:max-content 1fr;gap:2px 16px;margin:0 0 20px}.facts dt{color:var(--muted)}
.facts dd{margin:0;overflow-wrap:anywhere}
.counts{display:flex;flex-wrap:wrap;gap:10px;margin:0 0 8px}.count{background:var(--card);border:1px solid var(--line);
border-radius:6px;padding:10px 16px;min-width:104px}.count b{display:block;font-size:26px;line-height:1.1}
.count span{color:var(--muted);font-size:13px}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid var(--line);
padding:7px 10px;text-align:left;vertical-align:top}th{color:var(--muted);font-weight:600;font-size:13px}
td a{color:inherit}.sev{font-weight:700;white-space:nowrap}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
details{border:1px solid var(--line);border-left:5px solid var(--line);border-radius:6px;margin:0 0 10px;background:var(--card);
color:var(--fg)}details.f-critical{border-left-color:var(--critical)}details.f-high{border-left-color:var(--high)}
details.f-medium{border-left-color:var(--medium)}details.f-low{border-left-color:var(--low)}details.f-info{border-left-color:var(--info)}
summary{cursor:pointer;padding:10px 14px;font-weight:600}summary small{color:var(--muted);font-weight:400}
.body{padding:0 14px 12px}.body p{margin:6px 0}ul{margin:6px 0;padding-left:20px}
code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}.note{color:var(--muted)}
"""


def to_html(name, report, findings):
    esc = html.escape
    counts = summary_counts(findings)
    out = ["<!doctype html><html lang='en'><head><meta charset='utf-8'>",
           "<meta name='viewport' content='width=device-width,initial-scale=1'>",
           "<title>Hybrid app review</title><style>%s</style></head><body><main>" % _CSS,
           "<h1>Hybrid app review</h1>", "<p class='meta'>File <code>%s</code></p>" % esc(name), "<dl class='facts'>"]
    out += ["<dt>%s</dt><dd>%s</dd>" % (esc(k), esc(v)) for k, v in report.facts]
    out.append("</dl><div class='counts'>")
    out += ["<div class='count'><b class='%s'>%d</b><span>%s</span></div>" % (sev, counts[sev], sev.capitalize())
            for sev in SEVERITIES]
    out.append("</div><p class='note'>%s</p>" % esc(METHOD))
    if findings:
        out.append("<h2>Summary</h2><div class='wrap'><table><thead><tr><th>ID</th><th>Severity</th><th>Finding</th>"
                   "<th>Places</th></tr></thead><tbody>")
        for f in findings:
            out.append("<tr><td><a href='#%s'>%s</a></td><td class='sev %s'>%s</td><td>%s</td><td>%d</td></tr>"
                       % (f["id"], f["id"], f["severity"], f["severity"].capitalize(), esc(f["title"]), len(f["items"])))
        out.append("</tbody></table></div><h2>Findings</h2>")
    else:
        out.append("<h2>Findings</h2><p>No findings.</p>")
    for f in findings:
        opened = " open" if f["severity"] in ("critical", "high") else ""
        items = "".join("<li><code>%s</code></li>" % esc(i) for i in f["items"])
        out.append("<details id='%s' class='f-%s'%s><summary><span class='sev %s'>%s</span> &middot; %s %s <small>(%d "
                   "place%s)</small></summary><div class='body'><p><b>Why it matters:</b> %s</p><p><b>What to do:</b> %s</p>"
                   "<ul>%s</ul></div></details>"
                   % (f["id"], f["severity"], opened, f["severity"], f["severity"].capitalize(), f["id"], esc(f["title"]),
                      len(f["items"]), "" if len(f["items"]) == 1 else "s", esc(f["why"]), esc(f["fix"]), items))
    out.append("<h2>Not checked</h2><ul>" + "".join("<li>%s</li>" % esc(n) for n in report.not_checked) + "</ul>")
    out.append("</main></body></html>")
    return "".join(out)
