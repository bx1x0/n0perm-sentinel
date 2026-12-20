"""External cloud / container adapters (read-only by construction).

Cloud-account and cluster tools (kubectl, kubeaudit manifest mode aside,
pacu, aws, gcloud, az, cloudsploit) talk to the operator's own configured
account/cluster, so like prowler they carry ``network=True`` with
``target_param=None``: there is no host target to scope-gate, and safety
comes from strict read-only verb/operation/module allowlists enforced in
``build_argv``. Destructive verbs (kubectl delete/apply/exec, aws
terminate-*, gcloud ... delete, az ... delete, pacu privesc/exfil modules)
are rejected with ValueError before any argv exists. Local artifact tools
(syft, grype, dive, hadolint, tfsec, falco rules validation, polaris /
kubeaudit / kubescape manifest scans) are ``network=False``.

Every user value is a single argv element; leading-"-" values are rejected.
Parsers never raise on garbage.
"""
from __future__ import annotations

import json
import re

from sentinel.adapters.base import ExternalAdapter, get_str, safe_target
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_MAX_FINDINGS = 200
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
        "medium": Severity.MEDIUM, "moderate": Severity.MEDIUM,
        "low": Severity.LOW, "info": Severity.INFO, "unknown": Severity.INFO,
        "danger": Severity.HIGH, "warning": Severity.MEDIUM,
        "error": Severity.HIGH, "fail": Severity.MEDIUM}


def _sev(value, default=Severity.INFO):
    return _SEV.get(str(value).strip().lower(), default)


def _safe_path(value, name="path"):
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


def _ident(value, name):
    """Kubernetes/AWS-style identifier: no flags, no shell metacharacters."""
    v = str(value).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-/]*", v or ""):
        raise ValueError(f"{name} contains illegal characters: {v!r}")
    return v


def _enum(params, name, default, allowed):
    v = get_str(params, name, default).strip().lower() or default
    if v not in allowed:
        raise ValueError(f"{name} must be one of {sorted(allowed)}: {v!r}")
    return v


def _json(output):
    try:
        return json.loads(output or "")
    except (ValueError, TypeError):
        return None


def _lines(output):
    return str(output or "").splitlines()


# ---------------------------------------------------------------- kubectl

_KUBECTL_VERBS = {"get", "describe", "version", "auth-can-i"}
_KUBECTL_RESOURCES = {
    "pods", "deployments", "daemonsets", "statefulsets", "replicasets",
    "services", "ingresses", "nodes", "namespaces", "persistentvolumes",
    "persistentvolumeclaims", "serviceaccounts", "roles", "rolebindings",
    "clusterroles", "clusterrolebindings", "networkpolicies", "jobs",
    "cronjobs", "horizontalpodautoscalers", "poddisruptionbudgets",
    # Deliberately absent: secrets/configmaps (values), exec-able anything.
}
_KUBECTL_ACTIONS = {"get", "list", "watch"}


class KubectlAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="kubectl", category="cloud", kind="external", binary="kubectl",
        description="Read-only Kubernetes inspection of the operator's "
                    "configured cluster (get/describe/version/auth can-i "
                    "only; mutating verbs are rejected).",
        network=True, target_param=None,
        params=[
            ParamSpec("verb", default="get", enum=sorted(_KUBECTL_VERBS),
                      description="Read-only verb: get, describe, version, auth-can-i"),
            ParamSpec("resource", default="pods",
                      description="Resource type (allowlisted; no secrets)"),
            ParamSpec("name", description="Single resource name (optional)"),
            ParamSpec("namespace", description="Namespace (optional)"),
            ParamSpec("context", description="Kubeconfig context (optional)"),
            ParamSpec("action", default="list", enum=sorted(_KUBECTL_ACTIONS),
                      description="For auth-can-i: get, list or watch"),
        ])

    def build_argv(self, params):
        verb = get_str(params, "verb", "get").strip().lower() or "get"
        if verb not in _KUBECTL_VERBS:
            raise ValueError(
                f"kubectl verb not in read-only allowlist "
                f"{sorted(_KUBECTL_VERBS)}: {verb!r}")
        argv = ["kubectl"]
        context = get_str(params, "context").strip()
        if context:
            argv += ["--context", _ident(context, "context")]
        if verb == "version":
            return argv + ["version", "-o", "json"]
        resource = get_str(params, "resource", "pods").strip().lower() or "pods"
        if resource not in _KUBECTL_RESOURCES:
            raise ValueError(f"resource not in allowlist: {resource!r}")
        namespace = get_str(params, "namespace").strip()
        if verb == "auth-can-i":
            action = _enum(params, "action", "list", _KUBECTL_ACTIONS)
            argv += ["auth", "can-i", action, resource]
            if namespace:
                argv += ["-n", _ident(namespace, "namespace")]
            return argv
        argv.append(verb)
        name = get_str(params, "name").strip()
        argv.append(f"{resource}/{_ident(name, 'name')}" if name else resource)
        if namespace:
            argv += ["-n", _ident(namespace, "namespace")]
        if verb == "get":
            argv += ["-o", "json"]
        return argv

    def parse(self, output, params):
        verb = get_str(params, "verb", "get") or "get"
        target = f"kubernetes:{get_str(params, 'resource', 'pods') or 'pods'}"
        findings = []
        try:
            text = (output or "").strip()
            if verb == "auth-can-i":
                if text.lower().startswith("yes"):
                    findings.append(self.finding(
                        target, "kubectl auth can-i: yes", Severity.INFO,
                        evidence=text[:200]))
                elif text.lower().startswith("no"):
                    findings.append(self.finding(
                        target, "kubectl auth can-i: no", Severity.INFO,
                        evidence=text[:200]))
                return findings
            data = _json(output)
            if isinstance(data, dict):
                if "serverVersion" in data or "clientVersion" in data:
                    for key in ("clientVersion", "serverVersion"):
                        v = data.get(key) or {}
                        if isinstance(v, dict) and v.get("gitVersion"):
                            findings.append(self.finding(
                                "kubernetes", f"kubectl {key}: {v['gitVersion']}",
                                Severity.INFO, evidence=str(v)[:300]))
                    return findings[:_MAX_FINDINGS]
                items = data.get("items")
                if items is None and data.get("kind"):
                    items = [data]
                for item in items or []:
                    if not isinstance(item, dict):
                        continue
                    meta = item.get("metadata") or {}
                    name = str(meta.get("name") or "?")
                    ns = str(meta.get("namespace") or "")
                    kind = str(item.get("kind") or "resource")
                    status = item.get("status") or {}
                    phase = str(status.get("phase") or "") if isinstance(status, dict) else ""
                    sev = Severity.MEDIUM if phase in ("Failed", "Unknown") else Severity.INFO
                    findings.append(self.finding(
                        f"{ns}/{name}" if ns else name,
                        f"{kind} {name}" + (f" ({phase})" if phase else ""),
                        sev, evidence=f"kind={kind} namespace={ns} phase={phase}"))
                return findings[:_MAX_FINDINGS]
            # describe / plain text fallback
            for line in _lines(output):
                s = line.strip()
                m = re.match(r"(Name|Namespace|Status|Node|IP):\s+(.+)", s)
                if m:
                    sev = Severity.MEDIUM if m.group(2).strip() in (
                        "Failed", "Unknown") else Severity.INFO
                    findings.append(self.finding(
                        target, f"{m.group(1)}: {m.group(2).strip()[:120]}",
                        sev, evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


# ------------------------------------------------------- manifest scanners

class KubeauditAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="kubeaudit", category="cloud", kind="external", binary="kubeaudit",
        description="Audit local Kubernetes manifests for insecure settings "
                    "(privileged containers, root users, missing limits).",
        network=False, target_param="path",
        params=[ParamSpec("path", required=True,
                          description="Manifest file or directory to audit")])

    def build_argv(self, params):
        return ["kubeaudit", "all", "-f", _safe_path(get_str(params, "path"))]

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"(ERROR|WARN|WARNING|INFO)\b.*", s)
                if m and ("auditor" in s.lower() or "resource" in s.lower()
                          or "message" in s.lower() or len(s) > 25):
                    sev = _sev(m.group(1), Severity.MEDIUM)
                    findings.append(self.finding(
                        target, f"kubeaudit: {s[:160]}", sev, evidence=s[:500]))
                elif "no issues" in s.lower() or "all checks passed" in s.lower():
                    findings.append(self.finding(
                        target, "kubeaudit: no issues found", Severity.INFO,
                        evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class KubescapeAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="kubescape", category="cloud", kind="external", binary="kubescape",
        description="Scan local Kubernetes manifests against NSA/MITRE "
                    "hardening frameworks (JSON).",
        network=False, target_param="path",
        params=[
            ParamSpec("path", required=True, description="Manifest file or directory"),
            ParamSpec("framework", default="nsa",
                      enum=["nsa", "mitre", "allcontrols"],
                      description="Hardening framework"),
        ])

    def build_argv(self, params):
        framework = _enum(params, "framework", "nsa",
                          {"nsa", "mitre", "allcontrols"})
        return ["kubescape", "scan", "framework", framework,
                _safe_path(get_str(params, "path")),
                "--format", "json", "--format-version", "v2"]

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        data = _json(output)
        try:
            if isinstance(data, dict):
                summary = data.get("summaryDetails") or {}
                controls = summary.get("controls") or {}
                if isinstance(controls, dict):
                    for cid, ctrl in controls.items():
                        if not isinstance(ctrl, dict):
                            continue
                        status = str((ctrl.get("statusInfo") or {}).get("status")
                                     or ctrl.get("status") or "").lower()
                        if status in ("failed", "fail"):
                            findings.append(self.finding(
                                target,
                                f"Kubescape control failed: {ctrl.get('name') or cid}",
                                _sev(ctrl.get("severity"), Severity.MEDIUM),
                                evidence=f"control={cid} score={ctrl.get('score', '')}"))
                resources = data.get("resources") or []
                if isinstance(resources, list) and resources and not findings:
                    findings.append(self.finding(
                        target, f"Kubescape scanned {len(resources)} resources",
                        Severity.INFO, evidence=f"resources={len(resources)}"))
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                if re.search(r"\b(failed|severity|risk score)\b", s, re.I) and len(s) > 10:
                    findings.append(self.finding(
                        target, f"Kubescape: {s[:160]}", Severity.MEDIUM,
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class PolarisAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="polaris", category="cloud", kind="external", binary="polaris",
        description="Audit local Kubernetes manifests against Polaris "
                    "best-practice checks (JSON).",
        network=False, target_param="path",
        params=[ParamSpec("path", required=True,
                          description="Manifest file or directory to audit")])

    def build_argv(self, params):
        return ["polaris", "audit", "--audit-path",
                _safe_path(get_str(params, "path")), "--format", "json"]

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        data = _json(output)
        try:
            if isinstance(data, dict):
                results = data.get("Results") or []
                for result in results if isinstance(results, list) else []:
                    if not isinstance(result, dict):
                        continue
                    name = str(result.get("Name") or result.get("Kind") or "workload")
                    pod = result.get("PodResult") or {}
                    checks = []
                    if isinstance(pod, dict):
                        checks += list((pod.get("Results") or {}).items())
                        for container in pod.get("ContainerResults") or []:
                            if isinstance(container, dict):
                                checks += list((container.get("Results") or {}).items())
                    for check_id, check in checks:
                        if not isinstance(check, dict) or check.get("Success"):
                            continue
                        sev = _sev(check.get("Severity"), Severity.MEDIUM)
                        findings.append(self.finding(
                            name, f"Polaris check failed: {check_id}", sev,
                            description=str(check.get("Message") or "")[:400],
                            evidence=f"check={check_id} workload={name}"))
                score = data.get("Score")
                if score is not None:
                    findings.append(self.finding(
                        target, f"Polaris score: {score}", Severity.INFO,
                        evidence=f"score={score}"))
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                if re.search(r"\b(danger|warning|failed)\b", s, re.I) and len(s) > 10:
                    findings.append(self.finding(
                        target, f"Polaris: {s[:160]}", Severity.MEDIUM,
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class FalcoAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="falco", category="cloud", kind="external", binary="falco",
        description="Validate a local Falco rules file (check mode only; "
                    "never starts the runtime sensor).",
        network=False, target_param="path",
        params=[ParamSpec("path", required=True,
                          description="Falco rules YAML file to validate")])

    def build_argv(self, params):
        return ["falco", "-V", _safe_path(get_str(params, "path"))]

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                low = s.lower()
                if "error" in low or "invalid" in low or "failed" in low:
                    findings.append(self.finding(
                        target, f"Falco rules error: {s[:160]}", Severity.HIGH,
                        evidence=s[:500]))
                elif "warning" in low:
                    findings.append(self.finding(
                        target, f"Falco rules warning: {s[:160]}",
                        Severity.MEDIUM, evidence=s[:500]))
                elif "ok" in low or "valid" in low or "loaded" in low:
                    findings.append(self.finding(
                        target, f"Falco rules: {s[:160]}", Severity.INFO,
                        evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


# ------------------------------------------------- image / IaC local tools

class SyftAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="syft", category="cloud", kind="external", binary="syft",
        description="Generate an SBOM (package inventory) for a local path "
                    "or container image (JSON).",
        network=False, target_param="source",
        params=[ParamSpec("source", required=True,
                          description="Filesystem path or image reference")])

    def build_argv(self, params):
        return ["syft", _safe_ref(get_str(params, "source"), "source"),
                "-o", "json", "-q"]

    def parse(self, output, params):
        target = get_str(params, "source")
        findings = []
        data = _json(output)
        try:
            if isinstance(data, dict):
                artifacts = data.get("artifacts") or []
                by_type = {}
                for art in artifacts if isinstance(artifacts, list) else []:
                    if isinstance(art, dict):
                        by_type[str(art.get("type") or "package")] = \
                            by_type.get(str(art.get("type") or "package"), 0) + 1
                if artifacts:
                    findings.append(self.finding(
                        target, f"SBOM: {len(artifacts)} packages inventoried",
                        Severity.INFO,
                        evidence=", ".join(f"{k}={v}" for k, v in
                                           sorted(by_type.items()))[:500]))
                for art in (artifacts or [])[:50]:
                    if isinstance(art, dict) and art.get("name"):
                        findings.append(self.finding(
                            target,
                            f"Package: {art['name']} {art.get('version', '')}".strip(),
                            Severity.INFO,
                            evidence=f"type={art.get('type', '')} "
                                     f"licenses={art.get('licenses', '')}"[:300]))
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                if s and not s.startswith(("NAME", "---")) and len(s.split()) >= 2:
                    findings.append(self.finding(
                        target, f"Package: {s[:140]}", Severity.INFO,
                        evidence=s[:300]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class GrypeAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="grype", category="cloud", kind="external", binary="grype",
        description="Scan a local path or container image for known "
                    "vulnerabilities (JSON).",
        network=False, target_param="source",
        params=[ParamSpec("source", required=True,
                          description="Filesystem path or image reference")])

    def build_argv(self, params):
        return ["grype", _safe_ref(get_str(params, "source"), "source"),
                "-o", "json", "-q"]

    def parse(self, output, params):
        target = get_str(params, "source")
        findings = []
        data = _json(output)
        try:
            if isinstance(data, dict):
                for match in data.get("matches") or []:
                    if not isinstance(match, dict):
                        continue
                    vuln = match.get("vulnerability") or {}
                    art = match.get("artifact") or {}
                    vid = str(vuln.get("id") or "vulnerability")
                    pkg = str(art.get("name") or "")
                    fix = vuln.get("fix") or {}
                    versions = fix.get("versions") if isinstance(fix, dict) else []
                    findings.append(self.finding(
                        target, f"{vid} in {pkg}" if pkg else vid,
                        _sev(vuln.get("severity"), Severity.MEDIUM),
                        description=str(vuln.get("description") or "")[:400],
                        evidence=(f"installed={art.get('version', '')} "
                                  f"fixed={','.join(map(str, versions or []))}"),
                        references=[str(vuln["dataSource"])]
                        if vuln.get("dataSource") else []))
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                m = re.search(r"(CVE-\d{4}-\d{4,}|GHSA-[\w-]+)", line)
                if m:
                    sev = Severity.HIGH if re.search(
                        r"\b(Critical|High)\b", line) else Severity.MEDIUM
                    findings.append(self.finding(
                        target, f"{m.group(1)}: {line.strip()[:140]}", sev,
                        evidence=line.strip()[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class CosignAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="cosign", category="cloud", kind="external", binary="cosign",
        description="Verify a container image signature (key-based or "
                    "keyless identity/issuer). Verification only.",
        network=False, target_param="image",
        params=[
            ParamSpec("image", required=True, description="Image reference to verify"),
            ParamSpec("key", description="Public key file (key-based verify)"),
            ParamSpec("certificate_identity",
                      description="Expected signer identity (keyless verify)"),
            ParamSpec("certificate_oidc_issuer",
                      description="Expected OIDC issuer URL (keyless verify)"),
        ])

    def build_argv(self, params):
        image = _safe_ref(get_str(params, "image"), "image")
        key = get_str(params, "key").strip()
        identity = get_str(params, "certificate_identity").strip()
        issuer = get_str(params, "certificate_oidc_issuer").strip()
        if key and (identity or issuer):
            raise ValueError("give either key or certificate identity/issuer, not both")
        argv = ["cosign", "verify"]
        if key:
            argv += ["--key", _safe_path(key, "key")]
        elif identity and issuer:
            argv += ["--certificate-identity", _safe_ref(identity, "certificate_identity"),
                     "--certificate-oidc-issuer",
                     safe_target(issuer, url=True)]
        elif identity or issuer:
            raise ValueError("certificate_identity and certificate_oidc_issuer "
                             "must be given together")
        else:
            raise ValueError("one of key or certificate identity/issuer is required")
        return argv + [image]

    def parse(self, output, params):
        target = get_str(params, "image")
        findings = []
        try:
            text = output or ""
            if re.search(r"verification for .* --|The following checks were performed",
                         text):
                findings.append(self.finding(
                    target, "Image signature verified", Severity.INFO,
                    evidence=text.strip()[:500]))
            data = _json(text)
            records = data if isinstance(data, list) else [data] if data else []
            for rec in records:
                if isinstance(rec, dict):
                    critical = rec.get("critical") or {}
                    identity = (critical.get("identity") or {}) \
                        if isinstance(critical, dict) else {}
                    findings.append(self.finding(
                        target,
                        f"Signed image: {identity.get('docker-reference', target)}",
                        Severity.INFO, evidence=str(rec)[:500]))
            if re.search(r"(?i)error|no matching signatures|verification failed", text) \
                    and not findings:
                findings.append(self.finding(
                    target, "Image signature verification failed",
                    Severity.HIGH, evidence=text.strip()[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class DiveAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="dive", category="cloud", kind="external", binary="dive",
        description="Analyze a container image's layers for wasted space "
                    "(CI mode, non-interactive).",
        network=False, target_param="image",
        params=[ParamSpec("image", required=True, description="Image reference")])

    def build_argv(self, params):
        return ["dive", _safe_ref(get_str(params, "image"), "image"), "--ci"]

    def parse(self, output, params):
        target = get_str(params, "image")
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"efficiency:\s*([\d.]+)\s*%", s, re.I)
                if m:
                    eff = float(m.group(1))
                    findings.append(self.finding(
                        target, f"Image efficiency: {eff}%",
                        Severity.MEDIUM if eff < 90 else Severity.INFO,
                        evidence=s[:300]))
                    continue
                m = re.search(r"(wastedBytes|inefficientFiles|totalWastedBytes)"
                              r"[:\s]+([\d.]+ ?\w*)", s)
                if m:
                    findings.append(self.finding(
                        target, f"Dive {m.group(1)}: {m.group(2)}",
                        Severity.LOW, evidence=s[:300]))
                    continue
                if re.search(r"\bFAIL\b|inefficient", s, re.I) and len(s) > 8:
                    findings.append(self.finding(
                        target, f"Dive: {s[:160]}", Severity.MEDIUM,
                        evidence=s[:400]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class HadolintAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="hadolint", category="cloud", kind="external", binary="hadolint",
        description="Lint a local Dockerfile for best-practice and shell "
                    "issues (JSON).",
        network=False, target_param="path",
        params=[ParamSpec("path", required=True, description="Dockerfile path")])

    def build_argv(self, params):
        return ["hadolint", "--format", "json",
                _safe_path(get_str(params, "path"))]

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        data = _json(output)
        try:
            if isinstance(data, list):
                for issue in data:
                    if not isinstance(issue, dict):
                        continue
                    code = str(issue.get("code") or "hadolint")
                    findings.append(self.finding(
                        str(issue.get("file") or target),
                        f"{code}: {str(issue.get('message') or '')[:160]}",
                        _sev(issue.get("level"), Severity.MEDIUM),
                        evidence=f"line={issue.get('line', '')} code={code}"))
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                m = re.search(r":(\d+)\s+((?:DL|SC)\d+)\s+(\w+):\s*(.+)", line)
                if m:
                    findings.append(self.finding(
                        target, f"{m.group(2)}: {m.group(4)[:160]}",
                        _sev(m.group(3), Severity.MEDIUM),
                        evidence=line.strip()[:400]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


class TfsecAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="tfsec", category="cloud", kind="external", binary="tfsec",
        description="Scan local Terraform code for security misconfigurations "
                    "(JSON).",
        network=False, target_param="path",
        params=[ParamSpec("path", required=True,
                          description="Terraform directory to scan")])

    def build_argv(self, params):
        return ["tfsec", _safe_path(get_str(params, "path")),
                "--format", "json", "--no-colour"]

    def parse(self, output, params):
        target = get_str(params, "path")
        findings = []
        data = _json(output)
        try:
            if isinstance(data, dict):
                for result in data.get("results") or []:
                    if not isinstance(result, dict):
                        continue
                    loc = result.get("location") or {}
                    where = str(loc.get("filename") or target) \
                        if isinstance(loc, dict) else target
                    findings.append(self.finding(
                        where,
                        f"{result.get('long_id') or result.get('rule_id') or 'tfsec'}: "
                        f"{str(result.get('rule_description') or result.get('description') or '')[:160]}",
                        _sev(result.get("severity"), Severity.MEDIUM),
                        description=str(result.get("impact") or
                                        result.get("resolution") or "")[:400],
                        evidence=f"resource={result.get('resource', '')} "
                                 f"line={loc.get('start_line', '') if isinstance(loc, dict) else ''}",
                        references=[str(result["links"][0])]
                        if result.get("links") else []))
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                if re.search(r"\b(CRITICAL|HIGH|MEDIUM|LOW)\b", s) and \
                        re.search(r"(aws|azure|google|tfsec)", s, re.I):
                    findings.append(self.finding(
                        target, f"tfsec: {s[:160]}",
                        _sev(re.search(r"\b(CRITICAL|HIGH|MEDIUM|LOW)\b", s).group(1)),
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


# --------------------------------------------- cloud account (read-only)

class CloudsploitAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="cloudsploit", category="cloud", kind="external",
        binary="cloudsploit",
        description="Scan the operator's cloud account for misconfigurations "
                    "with CloudSploit (read-only checks).",
        network=True, target_param=None,
        params=[
            ParamSpec("cloud", default="aws", enum=["aws", "azure", "gcp", "oci"],
                      description="Cloud provider to scan"),
            ParamSpec("profile", description="Named credential profile (optional)"),
        ])

    def build_argv(self, params):
        cloud = _enum(params, "cloud", "aws", {"aws", "azure", "gcp", "oci"})
        argv = ["cloudsploit", "scan", "--cloud", cloud]
        profile = get_str(params, "profile").strip()
        if profile:
            argv += ["--profile", safe_target(profile)]
        return argv

    def parse(self, output, params):
        target = get_str(params, "cloud", "aws") or "aws"
        findings = []
        data = _json(output)
        try:
            records = []
            if isinstance(data, dict):
                records = data.get("results") or data.get("data") or []
            elif isinstance(data, list):
                records = data
            for rec in records if isinstance(records, list) else []:
                if not isinstance(rec, dict):
                    continue
                status = str(rec.get("status") or "").upper()
                if status in ("FAIL", "WARN", "WARNING"):
                    findings.append(self.finding(
                        str(rec.get("resource") or target),
                        f"CloudSploit {status}: {rec.get('title') or rec.get('plugin') or 'check'}",
                        Severity.HIGH if status == "FAIL" else Severity.MEDIUM,
                        description=str(rec.get("message") or "")[:400],
                        evidence=str(rec)[:500]))
            if findings:
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                m = re.search(r"\b(FAIL|WARN(?:ING)?|UNKNOWN)\b[:\s-]+(.{3,160})", s)
                if m:
                    findings.append(self.finding(
                        target, f"CloudSploit {m.group(1)}: {m.group(2).strip()[:140]}",
                        Severity.HIGH if m.group(1) == "FAIL" else Severity.MEDIUM,
                        evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_PACU_READ_MODULES = {
    "iam__enum_users", "iam__enum_roles", "iam__enum_policies",
    "iam__enum_permissions", "ec2__enum", "s3__enum", "lambda__enum",
    "rds__enum", "cloudtrail__download_event_history",
    "organizations__enum", "account__enum",
    # Deliberately absent: every privesc / exfil / persistence / destructive
    # module (iam__privesc_scan writes, ec2__startup_shell_script, ...).
}


class PacuAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="pacu", category="cloud", kind="external", binary="pacu",
        description="Run a read-only Pacu enumeration module against the "
                    "operator's AWS account (enum modules only; privesc, "
                    "exfiltration and persistence modules are rejected).",
        network=True, target_param=None,
        params=[
            ParamSpec("module", default="iam__enum_users",
                      enum=sorted(_PACU_READ_MODULES),
                      description="Read-only enumeration module"),
            ParamSpec("session", default="sentinel",
                      description="Pacu session name"),
        ])

    def build_argv(self, params):
        module = get_str(params, "module", "iam__enum_users").strip().lower() \
            or "iam__enum_users"
        if module not in _PACU_READ_MODULES:
            raise ValueError(f"pacu module not in read-only allowlist: {module!r}")
        session = _ident(get_str(params, "session", "sentinel") or "sentinel",
                         "session")
        return ["pacu", "--session", session, "--exec", "--module", module,
                "--module-args", ""]

    def parse(self, output, params):
        target = get_str(params, "module", "iam__enum_users") or "pacu"
        findings = []
        try:
            for line in _lines(output):
                s = line.strip()
                if re.search(r"(?i)\b(found|enumerated|users?|roles?|buckets?|"
                             r"instances?|functions?)\b.*\d", s) and len(s) > 8:
                    findings.append(self.finding(
                        target, f"Pacu: {s[:160]}", Severity.INFO,
                        evidence=s[:500]))
                elif re.search(r"(?i)admin|full access|privileged", s) and len(s) > 8:
                    findings.append(self.finding(
                        target, f"Pacu privilege signal: {s[:140]}",
                        Severity.MEDIUM, evidence=s[:500]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_AWS_READ_ONLY = {
    "sts": {"get-caller-identity"},
    "s3": {"ls"},
    "ec2": {"describe-instances", "describe-security-groups",
            "describe-vpcs", "describe-volumes"},
    "iam": {"list-users", "list-roles", "list-groups",
            "get-account-summary", "list-policies"},
    "lambda": {"list-functions"},
    "rds": {"describe-db-instances"},
    "eks": {"list-clusters"},
    "cloudtrail": {"describe-trails"},
    "kms": {"list-keys"},
    "secretsmanager": {"list-secrets"},  # names/metadata only, never values
}


class AwsAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="aws", category="cloud", kind="external", binary="aws",
        description="Read-only AWS CLI queries against the operator's own "
                    "account (service/operation allowlist; every mutating "
                    "operation is rejected).",
        network=True, target_param=None,
        params=[
            ParamSpec("service", default="sts", enum=sorted(_AWS_READ_ONLY),
                      description="AWS service"),
            ParamSpec("operation", default="get-caller-identity",
                      description="Read-only operation for the service"),
            ParamSpec("profile", description="Named credential profile (optional)"),
            ParamSpec("region", description="AWS region, e.g. us-east-1 (optional)"),
            ParamSpec("bucket", description="Bucket name for s3 ls (optional)"),
        ])

    def build_argv(self, params):
        service = get_str(params, "service", "sts").strip().lower() or "sts"
        operation = get_str(params, "operation", "get-caller-identity") \
            .strip().lower() or "get-caller-identity"
        if service not in _AWS_READ_ONLY or \
                operation not in _AWS_READ_ONLY[service]:
            raise ValueError(
                f"aws operation not in read-only allowlist: "
                f"{service} {operation!r}")
        argv = ["aws", service, operation]
        bucket = get_str(params, "bucket").strip()
        if bucket:
            if not (service == "s3" and operation == "ls"):
                raise ValueError("bucket is only valid for s3 ls")
            argv.append("s3://" + _ident(bucket, "bucket"))
        argv += ["--output", "json", "--no-cli-pager"]
        profile = get_str(params, "profile").strip()
        if profile:
            argv += ["--profile", safe_target(profile)]
        region = get_str(params, "region").strip()
        if region:
            if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", region):
                raise ValueError(f"invalid region: {region!r}")
            argv += ["--region", region]
        return argv

    def parse(self, output, params):
        service = get_str(params, "service", "sts") or "sts"
        operation = get_str(params, "operation", "") or ""
        target = f"aws:{service} {operation}".strip()
        findings = []
        data = _json(output)
        try:
            if isinstance(data, dict):
                # Security groups open to the world are the classic finding.
                for group in data.get("SecurityGroups") or []:
                    if not isinstance(group, dict):
                        continue
                    for perm in group.get("IpPermissions") or []:
                        if not isinstance(perm, dict):
                            continue
                        for rng in perm.get("IpRanges") or []:
                            if isinstance(rng, dict) and \
                                    rng.get("CidrIp") == "0.0.0.0/0":
                                findings.append(self.finding(
                                    str(group.get("GroupId") or target),
                                    f"Security group {group.get('GroupName', '')} "
                                    f"open to 0.0.0.0/0 on port "
                                    f"{perm.get('FromPort', 'all')}",
                                    Severity.HIGH,
                                    evidence=str(perm)[:500]))
                for key, value in data.items():
                    if isinstance(value, list):
                        findings.append(self.finding(
                            target, f"aws {service} {operation}: "
                                    f"{len(value)} {key}", Severity.INFO,
                            evidence=f"{key} count={len(value)}"))
                    elif isinstance(value, (str, int)):
                        findings.append(self.finding(
                            target, f"{key}: {value}", Severity.INFO,
                            evidence=f"{key}={value}"))
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                if s:
                    findings.append(self.finding(
                        target, f"aws: {s[:160]}", Severity.INFO,
                        evidence=s[:400]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_GCLOUD_READ_ONLY = {
    "auth list", "projects list", "compute instances list",
    "compute firewall-rules list", "container clusters list",
    "iam service-accounts list", "storage buckets list",
    "sql instances list", "functions list", "run services list",
    "organizations list",
}


class GcloudAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="gcloud", category="cloud", kind="external", binary="gcloud",
        description="Read-only gcloud list queries against the operator's "
                    "own GCP account (command allowlist; mutating commands "
                    "are rejected).",
        network=True, target_param=None,
        params=[
            ParamSpec("command", default="projects list",
                      enum=sorted(_GCLOUD_READ_ONLY),
                      description="Read-only gcloud command"),
            ParamSpec("project", description="GCP project id (optional)"),
        ])

    def build_argv(self, params):
        command = " ".join(get_str(params, "command", "projects list")
                           .strip().lower().split()) or "projects list"
        if command not in _GCLOUD_READ_ONLY:
            raise ValueError(
                f"gcloud command not in read-only allowlist: {command!r}")
        argv = ["gcloud"] + command.split() + ["--format=json"]
        project = get_str(params, "project").strip()
        if project:
            if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project):
                raise ValueError(f"invalid project id: {project!r}")
            argv.append(f"--project={project}")
        return argv

    def parse(self, output, params):
        command = get_str(params, "command", "projects list") or "projects list"
        target = f"gcloud:{command}"
        findings = []
        data = _json(output)
        try:
            if isinstance(data, list):
                findings.append(self.finding(
                    target, f"gcloud {command}: {len(data)} resources",
                    Severity.INFO, evidence=f"count={len(data)}"))
                for item in data[:50]:
                    if isinstance(item, dict):
                        name = str(item.get("name") or item.get("projectId")
                                   or item.get("email") or "")
                        if name:
                            findings.append(self.finding(
                                name, f"gcloud resource: {name}",
                                Severity.INFO, evidence=str(item)[:400]))
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                if s and not s.startswith(("NAME", "---")):
                    findings.append(self.finding(
                        target, f"gcloud: {s[:160]}", Severity.INFO,
                        evidence=s[:400]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


_AZ_READ_ONLY = {
    "account show", "account list", "vm list", "aks list",
    "storage account list", "sql server list", "role assignment list",
    "group list", "webapp list", "keyvault list",
}


class AzAdapter(ExternalAdapter):
    spec = ToolSpec(
        name="az", category="cloud", kind="external", binary="az",
        description="Read-only Azure CLI list/show queries against the "
                    "operator's own subscription (command allowlist; "
                    "mutating commands are rejected).",
        network=True, target_param=None,
        params=[
            ParamSpec("command", default="account show",
                      enum=sorted(_AZ_READ_ONLY),
                      description="Read-only az command"),
            ParamSpec("subscription",
                      description="Subscription id or name (optional)"),
        ])

    def build_argv(self, params):
        command = " ".join(get_str(params, "command", "account show")
                           .strip().lower().split()) or "account show"
        if command not in _AZ_READ_ONLY:
            raise ValueError(f"az command not in read-only allowlist: {command!r}")
        argv = ["az"] + command.split() + ["--output", "json"]
        subscription = get_str(params, "subscription").strip()
        if subscription:
            argv += ["--subscription", _ident(subscription, "subscription")]
        return argv

    def parse(self, output, params):
        command = get_str(params, "command", "account show") or "account show"
        target = f"az:{command}"
        findings = []
        data = _json(output)
        try:
            if isinstance(data, list):
                findings.append(self.finding(
                    target, f"az {command}: {len(data)} resources",
                    Severity.INFO, evidence=f"count={len(data)}"))
                for item in data[:50]:
                    if isinstance(item, dict):
                        name = str(item.get("name") or item.get("id") or "")
                        if name:
                            findings.append(self.finding(
                                name, f"Azure resource: {name}",
                                Severity.INFO, evidence=str(item)[:400]))
                return findings[:_MAX_FINDINGS]
            if isinstance(data, dict):
                for key in ("name", "id", "tenantId", "state", "user"):
                    if data.get(key) is not None:
                        findings.append(self.finding(
                            target, f"{key}: {data[key]}", Severity.INFO,
                            evidence=f"{key}={data[key]}"[:300]))
                return findings[:_MAX_FINDINGS]
            for line in _lines(output):
                s = line.strip()
                if s:
                    findings.append(self.finding(
                        target, f"az: {s[:160]}", Severity.INFO,
                        evidence=s[:400]))
        except Exception:
            pass
        return findings[:_MAX_FINDINGS]


CLOUD_NATIVE_ADAPTER_CLASSES = [
    KubectlAdapter, KubeauditAdapter, KubescapeAdapter, PolarisAdapter,
    FalcoAdapter, SyftAdapter, GrypeAdapter, CosignAdapter, DiveAdapter,
    HadolintAdapter, TfsecAdapter, CloudsploitAdapter, PacuAdapter,
    AwsAdapter, GcloudAdapter, AzAdapter,
]
