"""Reporting for N0PERM SENTINEL: JSON / Markdown / HTML renderers.

Each renderer takes an iterable of findings (``Finding`` objects or plain
dicts as produced by ``Finding.to_dict()``) plus an engagement label and
returns a string. Findings are sorted by severity rank descending
(critical first), then tool, then title.

HTML uses the N0PERM identity -- ivory ``#FAF6EE``, forest ``#12261D``,
burnt orange ``#A63D0A`` -- is fully self-contained (inline CSS, no
external assets) and escapes every piece of finding/engagement text with
:func:`html.escape`. Reference URLs are only rendered as links when they
parse as http(s); anything else is shown as escaped text.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from urllib.parse import urlparse

__all__ = ["render_json", "render_markdown", "render_html",
           "severity_summary", "sort_findings"]

_SEVERITIES = ["critical", "high", "medium", "low", "info"]
_RANK = {name: len(_SEVERITIES) - i for i, name in enumerate(_SEVERITIES)}


def _as_dict(finding) -> dict:
    if isinstance(finding, dict):
        d = dict(finding)
    elif hasattr(finding, "to_dict"):
        d = finding.to_dict()
    else:  # duck-typed object
        d = {k: getattr(finding, k, "") for k in
             ("tool", "target", "title", "severity", "description",
              "evidence", "references", "id", "created_at")}
    severity = str(d.get("severity", "info")).lower()
    # Severity enum str() may be "Severity.HIGH" on some Python versions;
    # .value handling: take the part after the last dot.
    severity = severity.rsplit(".", 1)[-1]
    if severity not in _RANK:
        severity = "info"
    return {
        "id": str(d.get("id", "")),
        "tool": str(d.get("tool", "")),
        "target": str(d.get("target", "")),
        "title": str(d.get("title", "")),
        "severity": severity,
        "description": str(d.get("description", "") or ""),
        "evidence": str(d.get("evidence", "") or ""),
        "references": [str(r) for r in (d.get("references") or [])],
        "created_at": str(d.get("created_at", "") or ""),
    }


def sort_findings(findings) -> list:
    """Normalise to dicts, sorted severity-rank desc, then tool/title."""
    normalised = [_as_dict(f) for f in (findings or [])]
    normalised.sort(key=lambda d: (-_RANK[d["severity"]],
                                   d["tool"].lower(), d["title"].lower()))
    return normalised


def severity_summary(findings) -> dict:
    """Counts per severity (all five keys always present) plus total."""
    counts = {name: 0 for name in _SEVERITIES}
    total = 0
    for finding in findings or []:
        counts[_as_dict(finding)["severity"]] += 1
        total += 1
    return {"total": total, "by_severity": counts}


def _generated_at() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def render_json(findings, engagement="") -> str:
    ordered = sort_findings(findings)
    payload = {
        "report": "n0perm-sentinel",
        "engagement": str(engagement or ""),
        "generated_at": _generated_at(),
        "summary": severity_summary(ordered),
        "findings": ordered,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _md_inline(text: str) -> str:
    """Make text safe for a single Markdown line / table cell."""
    return (str(text).replace("\r", " ").replace("\n", " ")
            .replace("|", "\\|").strip())


def render_markdown(findings, engagement="") -> str:
    ordered = sort_findings(findings)
    summary = severity_summary(ordered)
    lines = [
        "# N0PERM SENTINEL Report",
        "",
        f"- Engagement: {_md_inline(engagement) if engagement else '(unspecified)'}",
        f"- Generated: {_generated_at()}",
        f"- Total findings: {summary['total']}",
        "",
        "## Severity summary",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for name in _SEVERITIES:
        lines.append(f"| {name} | {summary['by_severity'][name]} |")
    lines.append("")

    if not ordered:
        lines += ["## Findings", "", "No findings recorded.", ""]
        return "\n".join(lines)

    lines.append("## Findings")
    current = None
    for finding in ordered:
        if finding["severity"] != current:
            current = finding["severity"]
            lines += ["", f"### {current.capitalize()} "
                          f"({summary['by_severity'][current]})"]
        lines += ["", f"#### {_md_inline(finding['title']) or '(untitled)'}",
                  "",
                  f"- Tool: `{_md_inline(finding['tool'])}`",
                  f"- Target: `{_md_inline(finding['target'])}`",
                  f"- Severity: {finding['severity']}"]
        if finding["description"]:
            lines += ["", finding["description"].strip()]
        if finding["evidence"]:
            evidence = finding["evidence"].replace("```", "` ` `")
            lines += ["", "Evidence:", "", "```", evidence, "```"]
        if finding["references"]:
            lines += ["", "References:"]
            lines += [f"- {_md_inline(ref)}" for ref in finding["references"]]
    lines.append("")
    return "\n".join(lines)


_BADGE_COLORS = {
    "critical": "#A63D0A",
    "high": "#C05621",
    "medium": "#975A16",
    "low": "#2F5D50",
    "info": "#5A6B62",
}

_CSS = """
body { background:#FAF6EE; color:#12261D; font-family:Georgia,'Times New Roman',serif;
       margin:0; padding:2rem 1rem; line-height:1.55; }
main { max-width:56rem; margin:0 auto; }
header { background:#12261D; color:#FAF6EE; border-radius:8px; padding:1.5rem 2rem; }
header h1 { margin:0 0 .25rem; font-size:1.6rem; letter-spacing:.04em; }
header .accent { color:#E08A4C; }
header p { margin:.15rem 0; color:#D8D2C4; font-size:.95rem; }
h2 { border-bottom:2px solid #A63D0A; padding-bottom:.3rem; margin-top:2rem; }
table { border-collapse:collapse; min-width:16rem; }
th, td { border:1px solid #C9C2AE; padding:.35rem .8rem; text-align:left; }
th { background:#12261D; color:#FAF6EE; }
.finding { background:#FFFFFF; border:1px solid #DDD6C2; border-left:5px solid #A63D0A;
           border-radius:6px; padding:1rem 1.25rem; margin:1rem 0; }
.finding h3 { margin:.2rem 0 .5rem; font-size:1.1rem; }
.meta { color:#43544B; font-size:.9rem; margin:.1rem 0; }
.badge { display:inline-block; color:#FAF6EE; border-radius:999px;
         padding:.1rem .65rem; font-size:.78rem; font-weight:bold;
         text-transform:uppercase; letter-spacing:.06em; }
pre { background:#12261D; color:#FAF6EE; border-radius:6px; padding:.8rem 1rem;
      overflow-x:auto; white-space:pre-wrap; word-break:break-word; font-size:.85rem; }
a { color:#A63D0A; }
footer { color:#5A6B62; font-size:.85rem; margin-top:2.5rem; }
""".strip()


def _reference_html(ref: str) -> str:
    parsed = urlparse(ref)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return (f'<a href="{html.escape(ref, quote=True)}">'
                f'{html.escape(ref)}</a>')
    return html.escape(ref)


def render_html(findings, engagement="") -> str:
    ordered = sort_findings(findings)
    summary = severity_summary(ordered)
    esc = html.escape

    summary_rows = "\n".join(
        f'<tr><td><span class="badge" style="background:{_BADGE_COLORS[name]}">'
        f'{esc(name)}</span></td><td>{summary["by_severity"][name]}</td></tr>'
        for name in _SEVERITIES)

    if ordered:
        cards = []
        for finding in ordered:
            parts = [
                '<article class="finding">',
                f'<span class="badge" style="background:'
                f'{_BADGE_COLORS[finding["severity"]]}">'
                f'{esc(finding["severity"])}</span>',
                f'<h3>{esc(finding["title"]) or "(untitled)"}</h3>',
                f'<p class="meta">Tool: {esc(finding["tool"])} &middot; '
                f'Target: {esc(finding["target"])}</p>',
            ]
            if finding["created_at"]:
                parts.append(f'<p class="meta">Recorded: '
                             f'{esc(finding["created_at"])}</p>')
            if finding["description"]:
                parts.append(f'<p>{esc(finding["description"])}</p>')
            if finding["evidence"]:
                parts.append(f'<pre>{esc(finding["evidence"])}</pre>')
            if finding["references"]:
                refs = "".join(f"<li>{_reference_html(r)}</li>"
                               for r in finding["references"])
                parts.append(f"<p>References:</p><ul>{refs}</ul>")
            parts.append("</article>")
            cards.append("\n".join(parts))
        findings_html = "\n".join(cards)
    else:
        findings_html = "<p>No findings recorded.</p>"

    engagement_line = (f"<p>Engagement: {esc(str(engagement))}</p>"
                       if engagement else "")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>N0PERM SENTINEL Report</title>
<style>
{_CSS}
</style>
</head>
<body>
<main>
<header>
<h1>N0PERM <span class="accent">SENTINEL</span> Report</h1>
{engagement_line}
<p>Generated: {esc(_generated_at())}</p>
<p>Total findings: {summary['total']}</p>
</header>
<h2>Severity summary</h2>
<table>
<tr><th>Severity</th><th>Count</th></tr>
{summary_rows}
</table>
<h2>Findings</h2>
{findings_html}
<footer>Generated by N0PERM SENTINEL. Findings are grouped by severity, highest first.</footer>
</main>
</body>
</html>
"""
