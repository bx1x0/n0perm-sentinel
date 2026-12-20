"""Extra report formats for N0PERM SENTINEL: SARIF, CSV, PDF, summary.

Stdlib only. Findings may be ``Finding`` objects or plain dicts (as from
``Finding.to_dict()``); normalisation/sorting is shared with
:mod:`sentinel.reporting`. All output is deterministic for a given input
(no wall-clock timestamps are embedded), and the executive summary states
only facts derived from the findings themselves -- it never invents
assets, impacts, or remediation status.
"""
from __future__ import annotations

import csv
import io
import json
import re
import textwrap
from collections import Counter
from urllib.parse import quote, urlparse

from sentinel import __version__
from sentinel.reporting import severity_summary, sort_findings

__all__ = ["render_sarif", "render_csv", "render_pdf", "executive_summary"]

_SEVERITIES = ["critical", "high", "medium", "low", "info"]
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}
# GitHub code-scanning style security-severity scores (0.0-10.0 strings).
_SECURITY_SEVERITY = {"critical": "9.5", "high": "7.5", "medium": "5.0",
                      "low": "2.0", "info": "0.0"}


def _rule_id(finding: dict) -> str:
    """Stable, readable rule id from tool + title."""
    raw = f"{finding['tool']}/{finding['title']}".lower()
    slug = re.sub(r"[^a-z0-9]+", "-", raw).strip("-")
    return (slug or "sentinel-finding")[:120].rstrip("-") or "sentinel-finding"


def _artifact_uri(target: str) -> str:
    """A non-empty URI reference for a finding target (SARIF requires one)."""
    target = (target or "").strip()
    if not target:
        return "unknown-target"
    parsed = urlparse(target)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return quote(target, safe=":/?#[]@!$&'()*+,;=%-._~")
    return quote(target, safe="/:@!$&'()*+,;=%-._~")


def render_sarif(findings, engagement="") -> str:
    """Render findings as a SARIF 2.1.0 log (JSON string).

    One rule per distinct (tool, title); one result per finding, sorted
    highest severity first. Severity maps to SARIF level
    (critical/high=error, medium=warning, low/info=note) and to a
    ``security-severity`` rule property.
    """
    ordered = sort_findings(findings)

    rules: dict[str, dict] = {}
    results = []
    for finding in ordered:
        rule_id = _rule_id(finding)
        if rule_id not in rules:
            rule = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9]", "",
                               finding["title"].title()) or "SentinelFinding",
                "shortDescription": {
                    "text": finding["title"] or "(untitled finding)"},
                "fullDescription": {
                    "text": finding["description"] or finding["title"]
                            or "(untitled finding)"},
                "defaultConfiguration": {
                    "level": _SARIF_LEVEL[finding["severity"]]},
                "properties": {
                    "tags": ["security", finding["severity"],
                             finding["tool"]] if finding["tool"]
                            else ["security", finding["severity"]],
                    "security-severity":
                        _SECURITY_SEVERITY[finding["severity"]],
                    "precision": "medium",
                },
            }
            for ref in finding["references"]:
                parsed = urlparse(ref)
                if parsed.scheme in ("http", "https") and parsed.netloc:
                    rule["helpUri"] = ref
                    break
            rules[rule_id] = rule

        message = finding["title"] or "(untitled finding)"
        if finding["description"]:
            message = f"{message}: {finding['description']}"
        result = {
            "ruleId": rule_id,
            "level": _SARIF_LEVEL[finding["severity"]],
            "kind": "informational" if finding["severity"] == "info"
                    else "fail",
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": _artifact_uri(finding["target"])},
                },
                "logicalLocations": [{
                    "name": finding["target"] or "unknown-target",
                    "kind": "resource",
                }],
            }],
            "properties": {
                "severity": finding["severity"],
                "tool": finding["tool"],
                "target": finding["target"],
                "findingId": finding["id"],
                "createdAt": finding["created_at"],
                "references": finding["references"],
            },
        }
        if finding["evidence"]:
            result["properties"]["evidence"] = finding["evidence"]
        if finding["id"]:
            result["partialFingerprints"] = {
                "sentinelFindingId/v1": finding["id"]}
        results.append(result)

    log = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "N0PERM SENTINEL",
                    "version": __version__,
                    "semanticVersion": __version__,
                    "informationUri": "https://n0perm.com",
                    "rules": [rules[key] for key in sorted(rules)],
                },
            },
            "results": results,
            "properties": {
                "engagement": str(engagement or ""),
                "summary": severity_summary(ordered),
            },
        }],
    }
    return json.dumps(log, indent=2, ensure_ascii=False)


_CSV_FIELDS = ["id", "tool", "target", "title", "severity", "description",
               "evidence", "references", "created_at"]


def _csv_safe(value: str) -> str:
    """Neutralise spreadsheet formula injection in a text cell."""
    if value and value[0] in "=+@\t\r":
        return "'" + value
    if value.startswith("-") and len(value) > 1 and not value[1].isdigit():
        return "'" + value
    return value


def render_csv(findings) -> str:
    """Render findings as CSV (header + one row per finding, sorted)."""
    ordered = sort_findings(findings)
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=_CSV_FIELDS,
                            lineterminator="\n")
    writer.writeheader()
    for finding in ordered:
        row = {key: _csv_safe(finding[key]) for key in _CSV_FIELDS
               if key != "references"}
        row["references"] = _csv_safe("; ".join(finding["references"]))
        writer.writerow(row)
    return buffer.getvalue()


def _top_counts(values, limit=5):
    counter = Counter(v for v in values if v)
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0].lower()))[:limit]


def executive_summary(findings, engagement="") -> str:
    """Deterministic plain-text executive summary of the findings.

    Every number and name in the output comes from the findings passed
    in; with no findings it says so rather than claiming the target is
    secure.
    """
    ordered = sort_findings(findings)
    summary = severity_summary(ordered)
    by_severity = summary["by_severity"]
    total = summary["total"]

    lines = ["N0PERM SENTINEL - Executive Summary", "=" * 36, ""]
    if engagement:
        lines += [f"Engagement: {engagement}", ""]

    if total == 0:
        lines += [
            "No findings were recorded for this engagement.",
            "",
            "That is a statement about this report only: it does not by "
            "itself establish that any target is secure, because it may "
            "also mean no checks ran or their results were not stored.",
            "",
            "Severity counts: critical 0, high 0, medium 0, low 0, info 0 "
            "(total 0).",
        ]
        return "\n".join(lines) + "\n"

    counts_text = ", ".join(f"{name} {by_severity[name]}"
                            for name in _SEVERITIES)
    targets = _top_counts([f["target"] for f in ordered], limit=10**9)
    tools = _top_counts([f["tool"] for f in ordered], limit=10**9)
    highest = next(name for name in _SEVERITIES if by_severity[name])

    lines += [
        f"This report records {total} finding"
        f"{'s' if total != 1 else ''} across {len(targets)} target"
        f"{'s' if len(targets) != 1 else ''}, produced by {len(tools)} "
        f"tool{'s' if len(tools) != 1 else ''}.",
        "",
        f"Severity counts: {counts_text} (total {total}).",
        f"The highest severity present is {highest} "
        f"({by_severity[highest]} finding"
        f"{'s' if by_severity[highest] != 1 else ''}).",
        "",
    ]

    urgent = by_severity["critical"] + by_severity["high"]
    if urgent:
        lines.append(
            f"{urgent} finding{'s are' if urgent != 1 else ' is'} rated "
            f"critical or high and should be addressed before the "
            f"lower-severity items.")
    elif by_severity["medium"]:
        lines.append(
            "No critical or high findings were recorded; the "
            f"{by_severity['medium']} medium-severity finding"
            f"{'s are' if by_severity['medium'] != 1 else ' is'} the "
            "highest priority in this report.")
    else:
        lines.append(
            "No critical, high, or medium findings were recorded; the "
            "findings below are low severity or informational.")

    lines += ["", "Top risks (highest severity first):"]
    for i, finding in enumerate(ordered[:5], start=1):
        lines.append(
            f"{i}. [{finding['severity']}] "
            f"{finding['title'] or '(untitled)'} "
            f"- target: {finding['target'] or '(unspecified)'} "
            f"(tool: {finding['tool'] or '(unspecified)'})")
    if total > 5:
        lines.append(f"   ...and {total - 5} further finding"
                     f"{'s' if total - 5 != 1 else ''} in the full report.")

    lines += ["", "Findings by target:"]
    lines += [f"- {name}: {count}" for name, count in targets[:5]]
    lines += ["", "Findings by tool:"]
    lines += [f"- {name}: {count}" for name, count in tools[:5]]

    lines += [
        "",
        "Recommended next steps:",
        "1. Review the top risks above and confirm each one against the "
        "evidence in the full report.",
        "2. Fix critical and high findings first, then medium, then the "
        "rest." if urgent or by_severity["medium"] else
        "2. Decide which low/informational items are worth acting on; "
        "none in this report is rated medium or above.",
        "3. Re-run the same checks after fixing and compare the new "
        "report with this one to confirm the findings are gone.",
        "",
        "This summary is derived only from the findings in this report; "
        "it makes no claim about assets or checks outside it.",
    ]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Hand-rolled minimal PDF 1.4
# --------------------------------------------------------------------------

_PAGE_W, _PAGE_H = 595, 842          # A4 in points
_MARGIN = 48
_TEXT_W = _PAGE_W - 2 * _MARGIN
_TOP, _BOTTOM = _PAGE_H - 64, 56     # usable text band (header/footer outside)

# (font resource, size) -> approx characters that fit the text width.
# Helvetica averages ~0.52em, Courier is exactly 0.6em per character.
def _wrap_width(font: str, size: float) -> int:
    factor = 0.6 if font == "F3" else 0.52
    return max(20, int(_TEXT_W / (size * factor)))


def _pdf_escape(text: str) -> bytes:
    """Escape a string for a PDF literal string, as cp1252 bytes."""
    clean = "".join(c if c >= " " or c in "\n\t" else " " for c in str(text))
    raw = clean.encode("cp1252", errors="replace")
    return (raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(")
               .replace(b")", b"\\)")
               .replace(b"\r", b" ").replace(b"\n", b" "))


def _layout_lines(findings, engagement):
    """Flatten the report to (text, font, size, leading, space_before, rgb)."""
    ordered = sort_findings(findings)
    summary = severity_summary(ordered)
    forest, orange, grey = (0.07, 0.15, 0.11), (0.65, 0.24, 0.04), (0.3, 0.35, 0.32)
    lines = []

    def add(text, font="F1", size=10, leading=None, before=0, color=forest):
        width = _wrap_width(font, size)
        wrapped = []
        for paragraph in str(text).split("\n"):
            wrapped += textwrap.wrap(
                paragraph, width=width, break_long_words=True,
                break_on_hyphens=False) or [""]
        for i, chunk in enumerate(wrapped):
            lines.append((chunk, font, size,
                          leading or size * 1.45,
                          before if i == 0 else 0, color))

    add("N0PERM SENTINEL Report", "F2", 18, before=0)
    if engagement:
        add(f"Engagement: {engagement}", "F1", 11, before=4, color=grey)
    add(f"Total findings: {summary['total']}", "F1", 11, before=2, color=grey)

    add("Severity summary", "F2", 13, before=16, color=orange)
    for name in _SEVERITIES:
        add(f"{name}: {summary['by_severity'][name]}", "F1", 10.5, before=1)

    add("Executive summary", "F2", 13, before=16, color=orange)
    # Skip the summary's own title block (first 3 lines + engagement line).
    summary_lines = executive_summary(ordered, engagement).splitlines()
    body = summary_lines[3:]
    if engagement and body and body[0].startswith("Engagement:"):
        body = body[2:] if len(body) > 1 and body[1] == "" else body[1:]
    for line in body:
        add(line, "F1", 10, before=3 if line == "" else 0)

    add("Findings", "F2", 13, before=16, color=orange)
    if not ordered:
        add("No findings recorded.", "F1", 10.5, before=4)
    for finding in ordered:
        add(f"[{finding['severity'].upper()}] "
            f"{finding['title'] or '(untitled)'}", "F2", 11.5, before=12)
        add(f"Tool: {finding['tool']}    Target: {finding['target']}",
            "F1", 9.5, color=grey)
        if finding["created_at"]:
            add(f"Recorded: {finding['created_at']}", "F1", 9.5, color=grey)
        if finding["description"]:
            add(finding["description"][:4000], "F1", 10, before=3)
        if finding["evidence"]:
            evidence = finding["evidence"]
            if len(evidence) > 2000:
                evidence = evidence[:2000] + "\n[evidence truncated in PDF]"
            add("Evidence:", "F2", 9.5, before=4)
            add(evidence, "F3", 8.5)
        if finding["references"]:
            add("References:", "F2", 9.5, before=4)
            for ref in finding["references"]:
                add(f"- {ref}", "F1", 9.5)
    return lines


def _paginate(lines):
    pages, current, y = [], [], _TOP
    for line in lines:
        _text, _font, _size, leading, before, _color = line
        needed = before + leading
        if current and y - needed < _BOTTOM:
            pages.append(current)
            current, y = [], _TOP
            before = 0
            line = (line[0], line[1], line[2], line[3], 0, line[5])
            needed = leading
        y -= needed
        current.append((line, y))
    if current or not pages:
        pages.append(current)
    return pages


def _page_stream(page_lines, page_no, page_count) -> bytes:
    ops = []
    # Header band + footer.
    ops.append(b"0.07 0.15 0.11 rg 0 806 595 36 re f")
    ops.append(b"BT /F2 11 Tf 1 1 1 rg 48 818 Td (N0PERM SENTINEL) Tj ET")
    footer = f"Page {page_no} of {page_count}"
    ops.append(b"BT /F1 8.5 Tf 0.3 0.35 0.32 rg 48 36 Td ("
               + _pdf_escape(footer) + b") Tj ET")
    for (text, font, size, _leading, _before, color), y in page_lines:
        if not text:
            continue
        ops.append(
            b"BT /" + font.encode() + b" "
            + f"{size:g}".encode() + b" Tf "
            + f"{color[0]:g} {color[1]:g} {color[2]:g}".encode()
            + b" rg " + f"{_MARGIN} {y:.1f}".encode() + b" Td ("
            + _pdf_escape(text) + b") Tj ET")
    return b"\n".join(ops) + b"\n"


def render_pdf(findings, engagement="") -> bytes:
    """Render findings as a minimal, valid PDF 1.4 document (bytes).

    Hand-rolled with correct xref offsets; A4, Helvetica/Courier core
    fonts (no embedding needed), text wrapped and paginated, all strings
    escaped. Deterministic for a given input.
    """
    pages = _paginate(_layout_lines(findings, engagement))
    page_count = len(pages)

    # Object plan: 1 Catalog, 2 Pages, 3 Helvetica, 4 Helvetica-Bold,
    # 5 Courier, then (Page, Contents) pairs from 6.
    objects: dict[int, bytes] = {}
    kids = " ".join(f"{6 + 2 * i} 0 R" for i in range(page_count))
    objects[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objects[2] = (f"<< /Type /Pages /Kids [{kids}] /Count {page_count} >>"
                  .encode())
    objects[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    objects[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
    objects[5] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"
    for i, page_lines in enumerate(pages):
        page_id, content_id = 6 + 2 * i, 7 + 2 * i
        objects[page_id] = (
            f"<< /Type /Page /Parent 2 0 R "
            f"/MediaBox [0 0 {_PAGE_W} {_PAGE_H}] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
            f"/Contents {content_id} 0 R >>").encode()
        stream = _page_stream(page_lines, i + 1, page_count)
        objects[content_id] = (b"<< /Length " + str(len(stream)).encode()
                               + b" >>\nstream\n" + stream + b"endstream")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    for obj_id in sorted(objects):
        offsets[obj_id] = len(out)
        out += f"{obj_id} 0 obj\n".encode() + objects[obj_id] + b"\nendobj\n"

    xref_pos = len(out)
    size = max(objects) + 1
    out += f"xref\n0 {size}\n".encode()
    out += b"0000000000 65535 f \n"
    for obj_id in range(1, size):
        out += f"{offsets[obj_id]:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {size} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n").encode()
    return bytes(out)
