"""External cloud / container / IaC adapters.

Every user value is placed as a single argv element; values that could be
read as flags (leading "-") are rejected. Parsers never raise: malformed
output yields whatever could be extracted, usually an empty list.
"""
from __future__ import annotations

import csv
import io
import json
import re

from sentinel.adapters.base import ExternalAdapter, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 200
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
        "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO,
        "unknown": Severity.INFO, "danger": Severity.HIGH,
        "warning": Severity.MEDIUM}


def _sev(value, default=Severity.INFO):
    return _SEV.get(str(value).strip().lower(), default)


def _safe_path(value, name="path"):
    """Local path / image ref: single argv element, no flag injection."""
    v = str(value).strip()
    if not v:
        raise ValueError(f"{name} is empty")
    if v.startswith("-"):
        raise ValueError(f"{name} must not start with '-': {v!r}")
    if any(ord(c) < 32 for c in v):
        raise ValueError(f"{name} contains control characters: {v!r}")
    return v


def _safe_ref(value, name="target"):
    v = _safe_path(value, name)
    if any(c in v for c in " \t;|&$`\\\"'<>"):
        raise ValueError(f"{name} contains illegal characters: {v!r}")
    return v


def _enum(params, name, default, allowed):
    v = get_str(params, name, default).strip().lower() or default
    if v not in allowed:
        raise ValueError(f"{name} must be one of {sorted(allowed)}: {v!r}")
    return v


def _word_list(params, name):
    """Comma/space separated identifiers -> validated argv elements."""
    raw = get_str(params, name, "")
    items = [i for i in re.split(r"[,\s]+", raw.strip()) if i]
    for i in items:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", i):
            raise ValueError(f"{name} contains invalid item: {i!r}")
    return items


def _target(params, name, default=""):
    return get_str(params, name, default) or default


class TrivyAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="trivy", category="cloud", kind="external", binary="trivy",
        description="Scan a local filesystem path or container image for "
                    "vulnerabilities, secrets and misconfigurations (JSON).",
        network=False, target_param="path",
        params=[
            ParamSpec("path", required=True,
                      description="Filesystem path (mode=fs) or image reference (mode=image)"),
            ParamSpec("mode", default="fs", enum=["fs", "image"],
                      description="Scan a filesystem path or a container image"),
        ])

    def build_argv(self, params):
        mode = _enum(params, "mode", "fs", {"fs", "image"})
        path = _safe_path(get_str(params, "path"), "path") if mode == "fs" \
            else _safe_ref(get_str(params, "path"), "path")
        return ["trivy", mode, "--format", "json", "--quiet", path]

    def parse(self, output, params):
        target = _target(params, "path")
        findings = []
        try:
            data = json.loads(output or "")
        except (ValueError, TypeError):
            return findings
        try:
            for result in (data.get("Results") or []) if isinstance(data, dict) else []:
                if not isinstance(result, dict):
                    continue
                where = str(result.get("Target") or target)
                for vuln in result.get("Vulnerabilities") or []:
                    if not isinstance(vuln, dict):
                        continue
                    vid = str(vuln.get("VulnerabilityID") or "vulnerability")
                    pkg = str(vuln.get("PkgName") or "")
                    findings.append(self.finding(
                        where, f"{vid} in {pkg}" if pkg else vid,
                        _sev(vuln.get("Severity"), Severity.MEDIUM),
                        description=str(vuln.get("Title") or vuln.get("Description") or "")[:500],
                        evidence=(f"installed={vuln.get('InstalledVersion', '')} "
                                  f"fixed={vuln.get('FixedVersion', '')}"),
                        references=[str(vuln["PrimaryURL"])] if vuln.get("PrimaryURL") else []))
                for secret in result.get("Secrets") or []:
                    if isinstance(secret, dict):
                        findings.append(self.finding(
                            where, f"Secret detected: {secret.get('Title', 'secret')}",
                            _sev(secret.get("Severity"), Severity.HIGH),
                            evidence=f"rule={secret.get('RuleID', '')} "
                                     f"line={secret.get('StartLine', '')}"))
                for mis in result.get("Misconfigurations") or []:
                    if isinstance(mis, dict) and str(mis.get("Status", "")).upper() == "FAIL":
                        findings.append(self.finding(
                            where, f"Misconfiguration: {mis.get('Title', mis.get('ID', ''))}",
                            _sev(mis.get("Severity"), Severity.MEDIUM),
                            description=str(mis.get("Message") or "")[:500],
                            evidence=str(mis.get("ID") or "")))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class ProwlerAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="prowler", category="cloud", kind="external", binary="prowler",
        description="Audit a cloud account (AWS/Azure/GCP) against security "
                    "best-practice checks using the operator's own credentials.",
        network=True, target_param=None,
        params=[
            ParamSpec("provider", default="aws", enum=["aws", "azure", "gcp"],
                      description="Cloud provider to audit"),
            ParamSpec("profile", description="Named credential profile (optional)"),
            ParamSpec("services", description="Comma-separated services, e.g. s3,iam (optional)"),
        ])

    def build_argv(self, params):
        provider = _enum(params, "provider", "aws", {"aws", "azure", "gcp"})
        argv = ["prowler", provider]
        profile = get_str(params, "profile").strip()
        if profile:
            argv += ["--profile", safe_target(profile)]
        services = _word_list(params, "services")
        if services:
            argv += ["--services"] + services
        return argv

    def parse(self, output, params):
        provider = _target(params, "provider", "aws")
        findings, seen = [], set()
        text = output or ""
        # JSON-lines findings (prowler json-ocsf / json-asff style records).
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            status = str(rec.get("status_code") or rec.get("Status") or
                         rec.get("status") or "").upper()
            if status not in ("FAIL", "FAILED"):
                continue
            check = str(rec.get("check_id") or rec.get("CheckID") or
                        rec.get("finding_info", {}).get("title", "") if
                        isinstance(rec.get("finding_info"), dict) else
                        rec.get("check_id") or "prowler check")
            resource = str(rec.get("resource_id") or rec.get("ResourceId") or
                           rec.get("resource_uid") or provider)
            key = (check, resource)
            if key in seen:
                continue
            seen.add(key)
            findings.append(self.finding(
                resource, f"Prowler FAIL: {check}",
                _sev(rec.get("severity") or rec.get("Severity"), Severity.HIGH),
                description=str(rec.get("status_extended") or
                                rec.get("StatusExtended") or "")[:500],
                evidence=line[:500]))
        if findings:
            return findings[:_MAX_FINDINGS]
        # CSV output: header row naming a STATUS column.
        try:
            rows = list(csv.DictReader(io.StringIO(text)))
        except Exception:
            rows = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            norm = {str(k).strip().upper(): (v or "") for k, v in row.items() if k}
            if norm.get("STATUS", "").strip().upper() not in ("FAIL", "FAILED"):
                continue
            check = norm.get("CHECK_ID") or norm.get("CHECKID") or "prowler check"
            resource = norm.get("RESOURCE_ID") or norm.get("RESOURCE_UID") or provider
            findings.append(self.finding(
                resource, f"Prowler FAIL: {check}",
                _sev(norm.get("SEVERITY"), Severity.HIGH),
                description=(norm.get("STATUS_EXTENDED") or "")[:500],
                evidence=", ".join(f"{k}={v}" for k, v in list(norm.items())[:6])[:500]))
        if findings:
            return findings[:_MAX_FINDINGS]
        # Plain-text summary lines.
        for line in text.splitlines():
            m = re.search(r"\bFAIL(?:ED)?\b[:\s-]+(.{3,160})", line)
            if m and "PASS" not in line.upper().split("FAIL")[0][-12:]:
                findings.append(self.finding(
                    provider, f"Prowler FAIL: {m.group(1).strip()[:120]}",
                    Severity.HIGH, evidence=line.strip()[:500]))
        return findings[:_MAX_FINDINGS]


class _BenchParser:
    """Shared [PASS]/[FAIL]/[WARN]/[INFO] parsing for bench-style tools."""

    def _parse_bench(self, output, target, fail_sev=Severity.MEDIUM):
        findings, passes = [], 0
        for line in (output or "").splitlines():
            m = re.match(r"\s*\[(PASS|FAIL|WARN|INFO)\]\s*(.+)", line)
            if not m:
                continue
            level, rest = m.group(1), m.group(2).strip()
            if level == "PASS":
                passes += 1
            elif level == "FAIL":
                findings.append(self.finding(target, f"FAIL: {rest[:160]}",
                                             fail_sev, evidence=line.strip()[:500]))
            elif level == "WARN":
                findings.append(self.finding(target, f"WARN: {rest[:160]}",
                                             Severity.LOW, evidence=line.strip()[:500]))
            else:
                findings.append(self.finding(target, f"INFO: {rest[:160]}",
                                             Severity.INFO, evidence=line.strip()[:500]))
        if passes:
            findings.append(self.finding(target, f"{passes} checks passed",
                                         Severity.INFO,
                                         evidence=f"pass_count={passes}"))
        return findings[:_MAX_FINDINGS]


class KubeBenchAdapter(_BenchParser, ExternalAdapter):
    spec = ToolSpec(
        name="kube-bench", category="cloud", kind="external", binary="kube-bench",
        description="Check the local Kubernetes node against the CIS Kubernetes Benchmark.",
        network=False, target_param=None,
        params=[ParamSpec("targets",
                          description="Comma-separated targets: master,node,etcd,"
                                      "controlplane,policies (optional)")])

    def build_argv(self, params):
        argv = ["kube-bench", "run"]
        targets = _word_list(params, "targets")
        allowed = {"master", "node", "etcd", "controlplane", "policies"}
        bad = [t for t in targets if t.lower() not in allowed]
        if bad:
            raise ValueError(f"targets contains invalid item: {bad[0]!r}")
        if targets:
            argv += ["--targets", ",".join(t.lower() for t in targets)]
        return argv

    def parse(self, output, params):
        try:
            return self._parse_bench(output, "kubernetes-node")
        except Exception:
            return []


class KubeHunterAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="kube-hunter", category="cloud", kind="external", binary="kube-hunter",
        description="Probe a Kubernetes host remotely for exposed services and "
                    "known weaknesses.",
        network=True, target_param="target",
        params=[ParamSpec("target", required=True,
                          description="Kubernetes host (IP or hostname) in scope")])

    def build_argv(self, params):
        return ["kube-hunter", "--remote", safe_target(get_str(params, "target"))]

    def parse(self, output, params):
        target = _target(params, "target")
        findings = []
        try:
            for line in (output or "").splitlines():
                s = line.strip(" |")
                if not s:
                    continue
                cve = re.search(r"CVE-\d{4}-\d{4,}", s)
                if cve or re.search(r"\b(vulnerab|exposed|unauthenticated|"
                                    r"open port|accessible)\b", s, re.I):
                    findings.append(self.finding(
                        target, s[:160],
                        Severity.HIGH if cve else Severity.MEDIUM,
                        evidence=s[:500]))
                elif re.match(r"(?:\d{1,3}\.){3}\d{1,3}:\d+", s):
                    findings.append(self.finding(target, f"Service: {s[:140]}",
                                                 Severity.INFO, evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class DockerBenchSecurityAdapter(_BenchParser, ExternalAdapter):
    spec = ToolSpec(
        name="docker-bench-security", category="cloud", kind="external",
        binary="docker-bench-security",
        description="Check the local Docker host against the CIS Docker Benchmark.",
        network=False, target_param=None, params=[])

    def build_argv(self, params):
        return ["docker-bench-security"]

    def parse(self, output, params):
        try:
            return self._parse_bench(output, "docker-host",
                                     fail_sev=Severity.MEDIUM)
        except Exception:
            return []


class ScoutSuiteAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="scoutsuite", category="cloud", kind="external", binary="scout",
        description="Audit a cloud account (AWS/Azure/GCP) with ScoutSuite using "
                    "the operator's own credentials.",
        network=True, target_param=None,
        params=[
            ParamSpec("provider", default="aws", enum=["aws", "azure", "gcp"],
                      description="Cloud provider to audit"),
            ParamSpec("profile", description="Named credential profile (optional)"),
            ParamSpec("services", description="Comma-separated services (optional)"),
        ])

    def build_argv(self, params):
        provider = _enum(params, "provider", "aws", {"aws", "azure", "gcp"})
        argv = ["scout", provider, "--no-browser"]
        profile = get_str(params, "profile").strip()
        if profile:
            argv += ["--profile", safe_target(profile)]
        services = _word_list(params, "services")
        if services:
            argv += ["--services"] + services
        return argv

    def parse(self, output, params):
        provider = _target(params, "provider", "aws")
        findings = []
        try:
            for line in (output or "").splitlines():
                s = line.strip()
                counts = [(n, lvl) for n, lvl in re.findall(
                    r"(\d+)\s+(danger|warning|good)\b", s, re.I) if int(n) > 0]
                if counts:
                    for n, lvl in counts:
                        findings.append(self.finding(
                            provider,
                            f"ScoutSuite: {n} {lvl.lower()} findings ({s[:100]})",
                            _sev(lvl), evidence=s[:500]))
                    continue
                m = re.match(r"\[?(danger|warning)\]?\s*[:\-]\s*(.+)", s, re.I)
                if m:
                    findings.append(self.finding(
                        provider, f"ScoutSuite {m.group(1).lower()}: {m.group(2)[:140]}",
                        _sev(m.group(1)), evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class CheckovAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="checkov", category="cloud", kind="external", binary="checkov",
        description="Scan local infrastructure-as-code for policy violations (JSON).",
        network=False, target_param="path",
        params=[
            ParamSpec("path", required=True, description="Directory of IaC to scan"),
            ParamSpec("framework", default="all",
                      enum=["all", "terraform", "kubernetes", "dockerfile",
                            "cloudformation", "arm", "helm", "bicep"],
                      description="IaC framework to scan"),
        ])

    def build_argv(self, params):
        framework = _enum(params, "framework", "all",
                          {"all", "terraform", "kubernetes", "dockerfile",
                           "cloudformation", "arm", "helm", "bicep"})
        argv = ["checkov", "-d", _safe_path(get_str(params, "path")),
                "-o", "json", "--compact"]
        if framework != "all":
            argv += ["--framework", framework]
        return argv

    def parse(self, output, params):
        target = _target(params, "path")
        findings = []
        try:
            data = json.loads(output or "")
        except (ValueError, TypeError):
            return findings
        reports = data if isinstance(data, list) else [data]
        try:
            for report in reports:
                if not isinstance(report, dict):
                    continue
                results = report.get("results") or {}
                for check in results.get("failed_checks") or []:
                    if not isinstance(check, dict):
                        continue
                    cid = str(check.get("check_id") or "checkov check")
                    name = str(check.get("check_name") or "")
                    where = str(check.get("file_path") or target)
                    resource = str(check.get("resource") or "")
                    findings.append(self.finding(
                        where, f"{cid}: {name}"[:200],
                        _sev(check.get("severity"), Severity.MEDIUM),
                        description=str(check.get("guideline") or "")[:500],
                        evidence=f"resource={resource} lines={check.get('file_line_range', '')}"))
                summary = report.get("summary") or {}
                if isinstance(summary, dict) and summary.get("passed"):
                    findings.append(self.finding(
                        target, f"Checkov: {summary['passed']} checks passed",
                        Severity.INFO, evidence=str(summary)[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class TerrascanAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="terrascan", category="cloud", kind="external", binary="terrascan",
        description="Scan local infrastructure-as-code for compliance violations (JSON).",
        network=False, target_param="path",
        params=[
            ParamSpec("path", required=True, description="Directory of IaC to scan"),
            ParamSpec("iac_type", default="terraform",
                      enum=["terraform", "k8s", "dockerfile", "helm", "arm", "kustomize"],
                      description="IaC type to scan"),
        ])

    def build_argv(self, params):
        iac = _enum(params, "iac_type", "terraform",
                    {"terraform", "k8s", "dockerfile", "helm", "arm", "kustomize"})
        return ["terrascan", "scan", "-i", iac, "-d",
                _safe_path(get_str(params, "path")), "-o", "json"]

    def parse(self, output, params):
        target = _target(params, "path")
        findings = []
        try:
            data = json.loads(output or "")
        except (ValueError, TypeError):
            return findings
        try:
            results = (data.get("results") or {}) if isinstance(data, dict) else {}
            for v in results.get("violations") or []:
                if not isinstance(v, dict):
                    continue
                findings.append(self.finding(
                    str(v.get("file") or target),
                    f"{v.get('rule_name') or v.get('rule_id') or 'terrascan violation'}",
                    _sev(v.get("severity"), Severity.MEDIUM),
                    description=str(v.get("description") or "")[:500],
                    evidence=(f"resource={v.get('resource_name', '')} "
                              f"line={v.get('line', '')} category={v.get('category', '')}")))
            summary = results.get("scan_summary") or {}
            if isinstance(summary, dict) and summary:
                findings.append(self.finding(
                    target, "Terrascan scan summary", Severity.INFO,
                    evidence=str(summary)[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


CLOUD_ADAPTER_CLASSES = [
    TrivyAdapter, ProwlerAdapter, KubeBenchAdapter, KubeHunterAdapter,
    DockerBenchSecurityAdapter, ScoutSuiteAdapter, CheckovAdapter,
    TerrascanAdapter,
]
