"""Command-line interface for N0PERM SENTINEL.

    sentinel assess example.com        # one command: confirm, scope, assess
    sentinel scope init|add|list|remove DOMAIN
    sentinel list-tools [--category X] [--json]
    sentinel check-capabilities [--json]
    sentinel analyze TARGET [--json]
    sentinel run TOOL --target T [--param k=v ...] [--scope scope.json]
                    [--db file] [--json]
    sentinel workflow NAME --target T [--scope scope.json] [--db file] [--json]
    sentinel report --db file --format json|md|html|sarif|csv|pdf|summary
                    [--out file] [--engagement LABEL]
    sentinel serve [--scope scope.json]
    sentinel dashboard [--scope scope.json] [--host 127.0.0.1] [--port 8765]
                       [--db file]
    sentinel agent PROFILE --target T [--scope scope.json] [--db file]
                   [--budget N] [--approve-intrusive] [--llm] [--json]
    sentinel llm list|status|test [--provider X] [--role R] [--json]
                   [--config sentinel-llm.json]
    sentinel verify-tools [--tool T] [--records PATH] [--matrix PATH]
                   [--fixture-only] [--json]
    sentinel intel enrich --db file [--online] [--track-lifecycle]
                   [--json]   # CVE/EPSS/KEV/OSV, offline by default
    (--plugins DIR may be added to list-tools/run/workflow/agent)

Exit codes: 0 ok, 1 tool/run failure or refusal, 2 usage error.
``main(argv)`` returns the exit code instead of raising ``SystemExit``
(argparse usage errors are converted to a ``2`` return; ``--help`` to 0).

Scope is mandatory for network tools: there is no implicit allow-all.
But nobody hand-writes JSON anymore: ``sentinel assess TARGET``
asks for authorization confirmation and creates the scope file, and
every command auto-discovers ``./scope.json`` or
``~/.sentinel/scope.json`` when ``--scope`` is omitted. ``serve``
defaults to deny-all unless a scope is supplied/discovered via
``--scope`` or the ``SENTINEL_SCOPE_FILE`` env var. Bare ``sentinel``
on a TTY opens a friendly menu; non-TTY prints help.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

__all__ = ["main", "parse_param"]

_INT_RE = re.compile(r"^-?\d+$")


def parse_param(text: str):
    """Parse one ``--param k=v`` value with int/bool coercion.

    ``true``/``false`` (any case) become booleans, integer literals become
    ints, everything else stays a string. Raises ``ValueError`` when the
    text is not of the form ``key=value`` with a non-empty key.
    """
    if "=" not in text:
        raise ValueError(f"--param must be of the form key=value: {text!r}")
    key, _, value = text.partition("=")
    key = key.strip()
    if not key:
        raise ValueError(f"--param key must not be empty: {text!r}")
    lowered = value.lower()
    if lowered in ("true", "false"):
        return key, lowered == "true"
    if _INT_RE.match(value):
        return key, int(value)
    return key, value


def _param_arg(text: str):
    try:
        return parse_param(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


# --- lazy contract imports (core/adapters are separate modules) -----------

def _load_registry(plugins_dir=None):
    from sentinel.core.registry import default_registry
    registry = default_registry()
    if plugins_dir:
        from sentinel.plugins import load_plugins
        load_plugins(plugins_dir, registry)
    return registry


def _registry_for(args):
    plugins = getattr(args, "plugins", None)
    return _load_registry(plugins) if plugins else _load_registry()


def _load_scope(path):
    from sentinel.core.config import load_scope_file
    return load_scope_file(path)


def _operator_identity():
    import getpass
    identity = os.environ.get("SENTINEL_OPERATOR_ID")
    if identity:
        return identity
    try:
        return getpass.getuser() or "cli-operator"
    except Exception:
        return "cli-operator"


def _make_context(scope, db_path=None, approve_intrusive=False,
                  dns_guard=False, approval_id=None, assessment_id=None,
                  requesting_agent="cli"):
    from sentinel.core.approvals import (InteractiveApprover,
                                         open_approval_store,
                                         warn_if_global_approval_env)
    from sentinel.core.context import ExecutionContext
    from sentinel.core.store import EvidenceStore
    warn_if_global_approval_env()
    store = EvidenceStore(db_path) if db_path else EvidenceStore()
    # CLI contexts always require a consumed per-action approval
    # for intrusive tools. --approve-intrusive wires an interactive
    # confirmer (prompt per exact operation; non-TTY creates a pending
    # approval instead of approving). Approvals live in --db when
    # given, else $SENTINEL_APPROVAL_DB / ~/.sentinel/approvals.db.
    approval_store = open_approval_store(db_path, audit_sink=store)
    assessment = assessment_id or getattr(scope, "engagement", "") or ""
    approver = None
    callback = None
    if approve_intrusive:
        approver = InteractiveApprover(
            approval_store, _operator_identity(),
            assessment_id=assessment, requesting_agent=requesting_agent)
        callback = approver.policy_callback
    # shared persistent rate-limit service (per-target/
    # tool/assessment/global budgets, cooldowns, concurrency leases),
    # configured by the engagement's rate_limits + env overrides.
    from sentinel.core.ratelimit import config_from_dict, default_service
    rate_limiter = default_service(
        persistent=True,
        base_config=config_from_dict(getattr(scope, "rate_limits", None)))
    return ExecutionContext(
        scope, store=store, require_approval=True,
        approval_callback=callback, dns_guard=dns_guard,
        rate_limiter=rate_limiter,
        approval_store=approval_store, approval_id=approval_id,
        assessment_id=assessment, requesting_agent=requesting_agent,
        operator_identity=_operator_identity(),
        interactive_approver=approver)


def _agent_approval_callback(ctx, args):
    """Approval callback for the agent/orchestrator layer.

    Interactive mode: prompt per exact operation (consent is then
    turned into a bound approval record at the registry gate).
    Presented approval ID: let only that record's exact tool/target
    through to the gate, which consumes it; everything else is
    skipped at the agent layer. Otherwise None (intrusive steps are
    skipped, as before -- run the exact tool or use the flag)."""
    approver = getattr(ctx, "interactive_approver", None)
    if approver is not None:
        return approver.agent_callback
    approval_id = getattr(args, "approval_id", None)
    store = getattr(ctx, "approval_store", None)
    if approval_id and store is not None:
        record = store.get(approval_id)
        if record is None:
            return None

        def _only_approved(tool, params):
            if str(tool).strip().lower() != record.tool:
                return False
            from sentinel.core.approvals import subject_from_params
            subject = subject_from_params(params or {})
            return not record.target or subject == record.target

        return _only_approved
    return None


def _open_store(db_path):
    from sentinel.core.store import EvidenceStore
    return EvidenceStore(db_path)


def _specs(registry):
    specs = []
    for adapter in registry.all():
        specs.append(getattr(adapter, "spec", adapter))
    return specs


def _spec_dict(spec) -> dict:
    from sentinel.core.subjects import resolve_subject_bindings
    bindings = resolve_subject_bindings(spec)
    return {
        "name": spec.name,
        "category": getattr(spec, "category", ""),
        "description": getattr(spec, "description", ""),
        "kind": getattr(spec, "kind", ""),
        "binary": getattr(spec, "binary", None),
        "network": bool(getattr(spec, "network", False)),
        "target_param": getattr(spec, "target_param", None),
        "params": [
            {"name": p.name, "type": p.type, "required": bool(p.required),
             "default": p.default, "description": p.description,
             "enum": p.enum}
            for p in (getattr(spec, "params", []) or [])
        ],
        "subjects": [b.to_dict() for b in bindings],
        "subject_types": sorted({t for b in bindings for t in b.types}),
    }


def _err(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)


# --- subcommands -----------------------------------------------------------

def _cmd_list_tools(args) -> int:
    registry = _registry_for(args)
    specs = _specs(registry)
    if args.category:
        specs = [s for s in specs if getattr(s, "category", "") == args.category]
    specs.sort(key=lambda s: (getattr(s, "category", ""), s.name))
    if args.json:
        print(json.dumps([_spec_dict(s) for s in specs], indent=2))
    else:
        for spec in specs:
            print(f"{spec.name}\t{getattr(spec, 'category', '')}\t"
                  f"{getattr(spec, 'kind', '')}\t"
                  f"{getattr(spec, 'description', '')}")
        print(f"{len(specs)} tool(s)")
    return 0


def _cmd_check_capabilities(args) -> int:
    registry = _registry_for(args)
    capabilities = registry.capabilities()
    if args.json:
        print(json.dumps(capabilities, indent=2))
    else:
        for cap in capabilities:
            state = "available" if cap.get("available") else "missing"
            binary = cap.get("binary") or "-"
            print(f"{cap.get('name')}\t{cap.get('kind')}\t{binary}\t{state}")
        available = sum(1 for c in capabilities if c.get("available"))
        print(f"{available}/{len(capabilities)} tool(s) available")
    return 0


def _cmd_analyze(args) -> int:
    from sentinel.workflows import analyze_target
    result = analyze_target(args.target)
    if args.json:
        print(json.dumps({"target": args.target, **result}, indent=2))
    else:
        print(f"target: {args.target}")
        print(f"type: {result['target_type']}")
        workflows = ", ".join(result["recommended_workflows"]) or "(none)"
        print(f"recommended workflows: {workflows}")
        print(f"rationale: {result['rationale']}")
    return 0


def _resolve_scope_path(args):
    """Explicit --scope, else auto-discovery; friendly error if none."""
    from sentinel.core.scopefile import (ScopeFileError,
                                         discover_scope_file,
                                         no_scope_message)
    path = discover_scope_file(getattr(args, "scope", None))
    if path is None:
        raise ScopeFileError(
            no_scope_message(getattr(args, "target", None)))
    return path


def _scoped_context(args):
    """Load scope + context for run/workflow/agent/orchestrate/assess."""
    scope = _load_scope(_resolve_scope_path(args))
    ctx = _make_context(scope, getattr(args, "db", None),
                        approve_intrusive=getattr(args, "approve_intrusive", False),
                        dns_guard=getattr(args, "dns_guard", False),
                        approval_id=getattr(args, "approval_id", None),
                        assessment_id=getattr(args, "assessment_id", None))
    return ctx, getattr(scope, "engagement", "") or ""


def _print_result(result_dict, as_json):
    if as_json:
        print(json.dumps(result_dict, indent=2))
        return
    status = "ok" if result_dict.get("ok") else "FAILED"
    print(f"{result_dict.get('tool')} -> {result_dict.get('target')} [{status}]")
    if result_dict.get("error"):
        print(f"error: {result_dict['error']}")
    for finding in result_dict.get("findings") or []:
        print(f"  [{finding.get('severity')}] {finding.get('title')}")
    print(f"{len(result_dict.get('findings') or [])} finding(s)")


def _cmd_run(args) -> int:
    registry = _registry_for(args)
    ctx, _engagement = _scoped_context(args)
    params = dict(args.param or [])
    if args.target is not None:
        adapter = registry.get(args.tool) if hasattr(registry, "get") else None
        spec = getattr(adapter, "spec", adapter) if adapter is not None else None
        target_param = getattr(spec, "target_param", None) or "target"
        params.setdefault(target_param, args.target)
    result = registry.run_tool(args.tool, ctx, params)
    result_dict = result.to_dict() if hasattr(result, "to_dict") else dict(result)
    _print_result(result_dict, args.json)
    return 0 if result_dict.get("ok") else 1


def _cmd_workflow(args) -> int:
    from sentinel.workflows import WORKFLOWS, run_workflow
    if args.name not in WORKFLOWS:
        _err(f"unknown workflow: {args.name} "
             f"(available: {', '.join(sorted(WORKFLOWS))})")
        return 2
    registry = _registry_for(args)
    ctx, _engagement = _scoped_context(args)
    outcome = run_workflow(args.name, registry, ctx, args.target)
    if args.json:
        print(json.dumps(outcome, indent=2))
    else:
        for result in outcome["results"]:
            suffix = " (optional)" if result.get("optional") else ""
            status = "ok" if result.get("ok") else "FAILED"
            line = f"{result.get('tool')}{suffix} [{status}]"
            if result.get("error"):
                line += f" {result['error']}"
            print(line)
            for finding in result.get("findings") or []:
                print(f"  [{finding.get('severity')}] {finding.get('title')}")
        summary = outcome["summary"]
        print(f"workflow {outcome['workflow']} on {outcome['target']}: "
              f"{summary['succeeded']}/{summary['total_steps']} step(s) ok, "
              f"{summary['skipped']} skipped, "
              f"{summary['findings']} finding(s)")
    return 0 if outcome["summary"]["failed_required"] == 0 else 1


def _cmd_report(args) -> int:
    if not os.path.exists(args.db):
        _err(f"evidence database not found: {args.db}")
        return 1
    from sentinel.reporting import render_html, render_json, render_markdown
    from sentinel.reporting.extra import (executive_summary, render_csv,
                                          render_pdf, render_sarif)
    store = _open_store(args.db)
    try:
        findings = store.findings()
    finally:
        close = getattr(store, "close", None)
        if callable(close):
            close()
    engagement = args.engagement or ""
    if args.format == "pdf":
        data = render_pdf(findings, engagement=engagement)
        out = args.out or "sentinel-report.pdf"
        with open(out, "wb") as fh:
            fh.write(data)
        print(f"wrote pdf report ({len(findings)} finding(s)) to {out}")
        return 0
    renderer = {"json": render_json, "md": render_markdown,
                "html": render_html, "sarif": render_sarif,
                "summary": executive_summary}.get(args.format)
    if args.format in ("consultancy", "consultancy-html", "consultancy-csv"):
        from sentinel.reporting.consultancy import (
            render_consultancy_csv, render_consultancy_html,
            render_consultancy_markdown)
        fn = {"consultancy": render_consultancy_markdown,
              "consultancy-html": render_consultancy_html,
              "consultancy-csv": render_consultancy_csv}[args.format]
        text = fn(findings, engagement=engagement)
    elif args.format == "csv":
        text = render_csv(findings)
    else:
        text = renderer(findings, engagement=engagement)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"wrote {args.format} report ({len(findings)} finding(s)) "
              f"to {args.out}")
    else:
        print(text)
    return 0


def _cmd_serve(args) -> int:
    from sentinel.mcp.server import serve_stdio
    scope = _load_scope(args.scope) if args.scope else None
    serve_stdio(scope=scope)  # registry/scope defaults inside serve_stdio
    return 0


def _cmd_dashboard(args) -> int:
    from sentinel.dashboard import serve
    scope = _load_scope(args.scope) if args.scope else None
    store = _open_store(args.db) if args.db else None
    serve(scope=scope, store=store, host=args.host, port=args.port)
    return 0


def _llm_client_for(args, role):
    """Advisory LLM callable for agent/orchestrate/assess, or None.

    Opt-in via --llm only: without it nothing changes (rule-only /
    MCP-only mode, no network, no key needed).  With it but no
    provider configured, warn and continue rule-only -- the LLM is
    advisory and must never block an assessment.  Key values are
    never printed; config errors are already secret-free.
    """
    if not getattr(args, "llm", False):
        return None
    from sentinel.llm import LLMConfigError, make_agent_llm_client
    try:
        client = make_agent_llm_client(
            role=role, config_path=getattr(args, "llm_config", None))
    except LLMConfigError as exc:
        print(f"warning: LLM config error ({exc}); "
              "continuing rule-only", file=sys.stderr)
        return None
    if client is None:
        print("warning: --llm given but no LLM provider is "
              "configured; continuing rule-only (MCP-only mode). "
              "See `sentinel llm status`.", file=sys.stderr)
    return client


def _cmd_llm(args) -> int:
    """sentinel llm list|status|test -- masked, never echoes keys."""
    from sentinel.llm import LLMClient, LLMConfigError, load_llm_config
    try:
        config = load_llm_config(config_path=args.config)
    except LLMConfigError as exc:
        _err(str(exc))
        return 2
    client = LLMClient(config)

    if args.llm_command == "list":
        rows = client.list_providers()
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for row in rows:
                key = "key:present" if row["key_present"] else "key:absent"
                if not row["requires_key"]:
                    key += " (optional)"
                state = "configured" if row["configured"] else \
                    "missing:" + ",".join(row["missing"])
                selected = " [selected]" if row["selected"] else ""
                print(f"{row['provider']}\t{row['display_name']}\t"
                      f"model={row['model'] or '-'}\t{key}\t{state}"
                      f"{selected}")
        return 0

    if args.llm_command == "status":
        status = client.status()
        if args.json:
            print(json.dumps(status, indent=2))
        else:
            primary = status["primary"]
            if primary:
                print(f"primary: {primary['provider']} "
                      f"model={primary['model']} "
                      f"key={'present' if primary['key_present'] else 'absent'}"
                      f" ({primary['key_source']}) "
                      f"configured={primary['configured']}")
            else:
                print("primary: none configured "
                      "(MCP-only / rule-only mode)")
            for role, slot in status["roles"].items():
                print(f"{role}: {slot['provider']} "
                      f"model={slot['model']} "
                      f"key={'present' if slot['key_present'] else 'absent'}"
                      f" configured={slot['configured']}")
            if status["fallback"]:
                print("fallback: " + ", ".join(
                    f"{s['provider']}/{s['model']}"
                    for s in status["fallback"]))
            print(f"enabled={status['enabled']} "
                  f"configured={status['configured']} "
                  f"mcp_only={status['mcp_only']} "
                  f"advisory_only={status['advisory_only']}")
            print(f"timeout={status['timeout_seconds']}s "
                  f"max_retries={status['max_retries']} "
                  f"budgets={status['budgets'] or 'none'}")
        return 0

    # test: connection/health check (list-models, no token spend).
    if getattr(args, "all", False):
        results = client.health_all(role=args.role,
                                    timeout=args.timeout)
    else:
        results = [client.health(provider=args.provider,
                                 role=args.role, timeout=args.timeout)]
    if args.json:
        print(json.dumps(results[0] if len(results) == 1 else results,
                         indent=2))
    else:
        for result in results:
            if result["healthy"]:
                available = result["model_available"]
                note = ("model available" if available else
                        "model not listed" if available is False else
                        "model availability unknown")
                print(f"{result['provider']} model={result['model']}: "
                      f"ok ({result['latency_ms']} ms, {note})")
            else:
                print(f"{result['provider'] or 'none'} "
                      f"model={result['model'] or '-'}: "
                      f"unhealthy [{result['error_category']}] "
                      f"{result['error'] or ''}".rstrip())
    return 0 if all(r["healthy"] for r in results) else 1


def _cmd_agent(args) -> int:
    from sentinel.agents import AssessmentAgent, SPECIALIST_PROFILES
    if args.profile not in SPECIALIST_PROFILES:
        _err(f"unknown profile: {args.profile} "
             f"(available: {', '.join(sorted(SPECIALIST_PROFILES))})")
        return 2
    registry = _load_registry(getattr(args, "plugins", None))
    ctx, _engagement = _scoped_context(args)
    approve = _agent_approval_callback(ctx, args)
    agent = AssessmentAgent(registry, ctx, args.profile,
                            step_budget=args.budget,
                            approval_callback=approve,
                            llm_client=_llm_client_for(args, "specialist"))
    outcome = agent.run(args.target)
    if args.json:
        print(json.dumps(outcome, indent=2, default=str))
    else:
        summary = outcome["summary"]
        print(f"agent {args.profile} on {args.target}: "
              f"{summary['steps_executed']} step(s), "
              f"{summary['findings']} finding(s), "
              f"{len(outcome['skipped'])} skipped")
        for finding in outcome["findings"]:
            print(f"  [{finding.get('severity')}] {finding.get('title')}")
        for rec in outcome["recommendations"][:10]:
            print(f"  next: {rec['tool']} - {rec['rationale']}")
    return 0




def _approvals_store(args):
    from sentinel.core.approvals import ApprovalStore, open_approval_store
    explicit = getattr(args, "approval_db", None)
    if explicit:
        return ApprovalStore(explicit)
    return open_approval_store(getattr(args, "db", None))


def _authenticate_operator(args, store):
    """Operator identity from --operator-token / $SENTINEL_OPERATOR_TOKEN,
    or None. ``--operator`` pins the expected identity."""
    from sentinel.core.approvals import operator_identity_for_token
    token = getattr(args, "operator_token", None) or os.environ.get(
        "SENTINEL_OPERATOR_TOKEN")
    if not token:
        return None
    expected = getattr(args, "operator", None)
    if expected:
        if store.verify_operator(expected, token):
            return expected
        identity = operator_identity_for_token(store, token)
        return identity if identity == expected else None
    return operator_identity_for_token(store, token)


def _print_approval(record, as_json):
    if as_json:
        print(json.dumps(record.to_dict(), indent=2))
        return
    print(f"{record.id}\t{record.status}\t{record.tool}\t"
          f"{record.target}\tassessment={record.assessment_id or '-'}"
          f"\trisk={record.risk_class}"
          f"\trequested_by={record.requesting_agent or '-'}"
          f"\toperator={record.operator_identity or '-'}"
          f"\tcreated={record.created_at}\texpires={record.expires_at}")
    print(f"  {record.operation}")


def _cmd_approvals(args) -> int:
    from sentinel.core.approvals import ApprovalError
    store = _approvals_store(args)
    command = args.approvals_command
    try:
        if command == "add-operator":
            # Bootstrap: first operator may be registered by whoever
            # has local CLI access; after that (or with an env-hash
            # operator provisioned) adding/rotating needs an existing
            # operator token.
            existing = store.list_operators()
            env_hash = os.environ.get("SENTINEL_OPERATOR_TOKEN_HASH")
            if existing or env_hash:
                if _authenticate_operator(args, store) is None:
                    _err("operator authentication failed: adding an "
                         "operator requires an existing operator token "
                         "(--operator-token or SENTINEL_OPERATOR_TOKEN)")
                    return 1
            token = store.register_operator(
                args.operator_id, token=getattr(args, "token", None))
            if args.json:
                print(json.dumps({"operator": args.operator_id,
                                  "token": token}, indent=2))
            else:
                print(f"operator registered: {args.operator_id}")
                print("operator token (shown once, store it safely): "
                      f"{token}")
            return 0

        identity = _authenticate_operator(args, store)
        if identity is None:
            _err("operator authentication failed: pass --operator-token "
                 "or set SENTINEL_OPERATOR_TOKEN (register one with "
                 "`sentinel approvals add-operator OPERATOR_ID`)")
            return 1

        if command == "list":
            records = store.list(status=getattr(args, "status", None),
                                 limit=args.limit)
            if args.json:
                print(json.dumps([r.to_dict() for r in records], indent=2))
            else:
                for record in records:
                    _print_approval(record, False)
                print(f"{len(records)} approval(s)")
            return 0
        if command == "show":
            record = store.get(args.approval_id)
            if record is None:
                _err(f"approval not found: {args.approval_id}")
                return 1
            _print_approval(record, args.json)
            if not args.json:
                for event in store.audit_events(record.id):
                    print(f"  [{event['ts']}] {event['event']} "
                          f"by {event['actor'] or '-'}"
                          + (f": {event['detail']}" if event["detail"]
                             else ""))
            return 0
        if command in ("approve", "reject"):
            decide = store.approve if command == "approve" else store.reject
            record = decide(args.approval_id, identity,
                            note=getattr(args, "note", "") or "")
            _print_approval(record, args.json)
            if command == "approve" and not args.json:
                print("retry the exact same operation with "
                      f"--approval-id {record.id} (single-use, expires "
                      f"{record.expires_at})")
            return 0
        _err(f"unknown approvals command: {command}")
        return 2
    except ApprovalError as exc:
        _err(str(exc))
        return 1
    finally:
        store.close()

def _cmd_health(args) -> int:
    from sentinel.core.health import format_health_report, health_report
    report = health_report(_registry_for(args))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_health_report(report))
    summary = report["summary"]
    return 1 if (summary["broken"] or summary["outdated"]) else 0


def _cmd_verify_tools(args) -> int:
    """Verification harness: honest per-tool status + persisted records.

    Absent binaries cap at fixture-tested; real-binary-verified needs
    the real binary plus a safe localhost/fixture execution probe.
    Exit 1 when any selected tool is only Implemented (fixture checks
    failed); missing binaries alone do not fail the run.
    """
    from sentinel.core.verification import (
        VerificationStatus, VerificationStore,
        render_verification_matrix, summarise_records, verify_tools)
    registry = _registry_for(args)
    records_path = None if args.no_persist else (
        args.records or os.path.join(
            os.path.expanduser("~"), ".sentinel", "verification.json"))
    try:
        records = verify_tools(
            registry, tools=args.tool or None, category=args.category,
            timeout=args.timeout, fixture_only=args.fixture_only,
            safe_execution=not args.no_safe_execution,
            workers=args.workers, records_path=records_path)
    except ValueError as exc:
        _err(str(exc))
        return 2
    if args.matrix:
        # Matrix covers the whole registry: latest record per tool,
        # with this run's records taking precedence.
        all_records = list(records)
        if records_path and os.path.exists(records_path):
            all_records = list(
                VerificationStore(records_path).latest().values())
        parent = os.path.dirname(os.path.abspath(args.matrix))
        os.makedirs(parent, exist_ok=True)
        with open(args.matrix, "w", encoding="utf-8") as fh:
            fh.write(render_verification_matrix(registry, all_records))
    summary = summarise_records(records)
    if args.json:
        print(json.dumps(
            {"summary": summary,
             "records_path": records_path,
             "matrix_path": args.matrix,
             "records": [r.to_dict() for r in records]},
            indent=2, default=str))
    else:
        for record in records:
            version = record.version or "-"
            path = record.binary_path or "-"
            print(f"{record.status.label:<22} {record.tool:<28} "
                  f"{record.kind:<9} {version:<10} {path}")
        print(f"{summary['total']} tool(s): "
              f"{summary['real-binary-verified']} real-binary-verified, "
              f"{summary['fixture-tested']} fixture-tested, "
              f"{summary['implemented']} implemented; "
              f"binaries present {summary['binary_present']}, "
              f"absent {summary['binary_absent']}")
        if records_path:
            print(f"records: {records_path}")
        if args.matrix:
            print(f"matrix: {args.matrix}")
    return 1 if any(r.status is VerificationStatus.IMPLEMENTED
                    for r in records) else 0


def _cmd_orchestrate(args) -> int:
    from sentinel.agents.orchestrator import OrchestratorAgent
    registry = _registry_for(args)
    ctx, _engagement = _scoped_context(args)
    approve = _agent_approval_callback(ctx, args)
    orch = OrchestratorAgent(
        registry, ctx, approval_callback=approve,
        step_budget=args.budget,
        llm_client=_llm_client_for(args, "orchestrator"))
    outcome = orch.run(args.objective, args.target,
                       extra_params=dict(args.param or []))
    if args.json:
        print(json.dumps(outcome, indent=2, default=str))
    else:
        summary = outcome["summary"]
        print(f"orchestrator on {args.target}: "
              f"{summary['steps_executed']} step(s), "
              f"{len(outcome['findings'])} finding(s), "
              f"agents: {', '.join(outcome['agents_used'])}")
        for item in outcome["prioritized"][:15]:
            f = item["finding"]
            print(f"  [{item['priority']}] [{f.get('severity')}] {f.get('title')}")
        for rec in outcome["next_steps"][:10]:
            print(f"  next: {rec['tool']} - {rec['rationale']}")
    return 1 if outcome["summary"].get("scope_refused") else 0


def _cmd_intel(args) -> int:
    if args.intel_command == "enrich":
        if not os.path.exists(args.db):
            _err(f"evidence database not found: {args.db}")
            return 1
        from sentinel.intel import VulnIntelEngine
        store = _open_store(args.db)
        try:
            findings = store.findings()
        finally:
            store.close()
        engine = VulnIntelEngine(cache_dir=args.cache_dir,
                                 allow_network=args.online)
        lifecycle = None
        if getattr(args, "track_lifecycle", False):
            from sentinel.intel import FindingLifecycle
            lifecycle = FindingLifecycle(args.db)
        try:
            enriched = [e.to_dict() for e in engine.enrich(
                findings, lifecycle=lifecycle)]
        finally:
            if lifecycle is not None:
                lifecycle.close()
        if args.json:
            print(json.dumps(enriched, indent=2, default=str))
        else:
            for e in enriched:
                kev = " KEV" if e["kev"]["listed"] else ""
                osv = (" OSV:" + ",".join(e["osv_ids"])
                       if e.get("osv", {}).get("matched") else "")
                fixed = ""
                if e.get("osv", {}).get("fixed_versions"):
                    fixed = (" fix:" + ",".join(
                        e["osv"]["fixed_versions"]))
                print(f"[{e['contextual_risk']:.0f}] [{e['severity']}] "
                      f"[{e.get('remediation_priority', '')}] "
                      f"{e['title']} ({e['confidence']}{kev}{osv}{fixed})")
            print(f"{len(enriched)} enriched finding(s)")
        return 0
    # status transition
    from sentinel.intel import FindingLifecycle, InvalidTransitionError
    lifecycle = FindingLifecycle(args.db)
    try:
        lifecycle.register(args.finding_id)
        lifecycle.transition(args.finding_id, args.status,
                             actor="cli", note=args.note or "")
    except (InvalidTransitionError, KeyError) as exc:
        _err(str(exc))
        return 1
    finally:
        lifecycle.close()
    print(f"{args.finding_id} -> {args.status}")
    return 0


def _confirm_authorization(target, assume_yes=False, input_fn=None) -> bool:
    """Explicit human authorization gate for scope creation."""
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        return False
    ask = input_fn or input
    try:
        answer = ask(
            f"Do you own or have written permission to test {target}? [y/N] ")
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return str(answer).strip().lower() in ("y", "yes")


def _cmd_assess(args) -> int:
    """One command: confirm authorization, create scope, assess, report."""
    from sentinel.core.scopefile import (ScopeFileError, add_domain,
                                         discover_scope_file,
                                         ensure_target_subjects, init_scope,
                                         normalize_domain,
                                         target_in_scope_file)
    try:
        domain = normalize_domain(args.target)
    except ScopeFileError as exc:
        _err(str(exc))
        return 2
    if args.workflow:
        from sentinel.workflows import WORKFLOWS
        if args.workflow not in WORKFLOWS:
            _err(f"unknown workflow: {args.workflow} "
                 f"(available: {', '.join(sorted(WORKFLOWS))})")
            return 2

    scope_path = discover_scope_file(args.scope)
    needs_authorization = (
        scope_path is None
        or not os.path.exists(scope_path)
        or not target_in_scope_file(scope_path, args.target))
    if needs_authorization:
        if not _confirm_authorization(
                domain, assume_yes=args.yes_i_am_authorized):
            _err(f"not authorized: {domain} was not added to scope and "
                 "nothing was tested. If you do have permission, re-run "
                 "and answer y, or pass --yes-i-am-authorized.")
            return 1
        if scope_path is None or not os.path.exists(scope_path):
            scope_path, _created = init_scope(domain, path=args.scope)
            print(f"scope created: {scope_path} "
                  f"({domain}, *.{domain}, www.{domain})")
        else:
            added = add_domain(domain, scope_path)
            print(f"scope updated: {scope_path} "
                  f"(added {', '.join(added) or 'nothing new'})")
    else:
        # Already authorized: make sure the derived URL/API-endpoint
        # subjects exist (legacy scope files predate subject fields).
        ensure_target_subjects(scope_path, domain)
    args.scope = str(scope_path)
    args.db = args.db or "sentinel.db"
    registry = _registry_for(args)
    ctx, engagement = _scoped_context(args)

    if args.workflow:
        from sentinel.workflows import run_workflow
        outcome = run_workflow(args.workflow, registry, ctx, args.target)
        findings = [f for r in outcome["results"]
                    for f in (r.get("findings") or [])]
        summary = outcome["summary"]
        print(f"workflow {outcome['workflow']} on {args.target}: "
              f"{summary['succeeded']}/{summary['total_steps']} step(s) ok, "
              f"{summary['findings']} finding(s)")
        exit_code = 0 if summary["failed_required"] == 0 else 1
    else:
        from sentinel.agents.orchestrator import OrchestratorAgent
        approve = _agent_approval_callback(ctx, args)
        orch = OrchestratorAgent(
            registry, ctx, approval_callback=approve,
            step_budget=args.budget,
            llm_client=_llm_client_for(args, "orchestrator"))
        objective = args.objective or f"assess {domain}"
        outcome = orch.run(objective, args.target)
        findings = outcome["findings"]
        summary = outcome["summary"]
        print(f"assessment of {args.target}: "
              f"{summary['steps_executed']} step(s), "
              f"{len(findings)} finding(s), "
              f"agents: {', '.join(outcome['agents_used'])}")
        for item in outcome["prioritized"][:15]:
            f = item["finding"]
            print(f"  [{item['priority']}] [{f.get('severity')}] "
                  f"{f.get('title')}")
        exit_code = 1 if summary.get("scope_refused") else 0

    if args.json:
        print(json.dumps(outcome, indent=2, default=str))
    # Always leave a readable report behind.
    from sentinel.reporting import render_markdown
    store = _open_store(args.db)
    try:
        stored = store.findings()
    finally:
        store.close()
    report_path = args.report or "sentinel-report.md"
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write(render_markdown(
            stored, engagement=engagement or f"assessment - {domain}"))
    print(f"report: {os.path.abspath(report_path)}")
    print(f"evidence db: {os.path.abspath(args.db)}")
    return exit_code


def _cmd_scope(args) -> int:
    from sentinel.core.scopefile import (ScopeFileError, add_domain,
                                         add_subject, default_scope_path,
                                         discover_scope_file, init_scope,
                                         remove_domain, remove_subject,
                                         scope_summary)
    try:
        if args.scope_command == "init":
            path, created = init_scope(args.domain, path=args.scope)
            print(f"{'created' if created else 'updated'} scope: {path}")
            _print_scope(scope_summary(path))
            return 0
        path = discover_scope_file(args.scope)
        if args.scope_command == "add":
            if path is None or not os.path.exists(path):
                path, _ = init_scope(args.domain, path=args.scope)
                print(f"created scope: {path}")
            else:
                added = add_domain(args.domain, path)
                print(f"added to {path}: {', '.join(added) or '(already in scope)'}")
            _print_scope(scope_summary(path))
            return 0
        if path is None or not os.path.exists(path):
            _err("no scope file found. Create one with: "
                 "sentinel scope init example.com")
            return 1
        if args.scope_command == "list":
            _print_scope(scope_summary(path))
            return 0
        if args.scope_command in ("add-subject", "remove-subject"):
            if args.scope_command == "add-subject":
                changed = add_subject(args.field, args.value, path)
                verb = "added to"
            else:
                changed = remove_subject(args.field, args.value, path)
                verb = "removed from"
            print(f"{verb} {path}: "
                  f"{args.field}={', '.join(changed) or '(no change)'}")
            _print_scope(scope_summary(path))
            return 0
        # remove
        removed = remove_domain(args.domain, path)
        if removed:
            print(f"removed from {path}: {', '.join(removed)}")
        else:
            print(f"{args.domain} was not in {path}")
        _print_scope(scope_summary(path))
        return 0
    except ScopeFileError as exc:
        _err(str(exc))
        return 1


def _print_scope(summary) -> None:
    print(f"scope file: {summary['path']}")
    if summary["engagement"]:
        print(f"engagement: {summary['engagement']}")
    for key in ("domains", "ips", "cidrs"):
        values = summary[key]
        print(f"{key}: {', '.join(values) if values else '(none)'}")
    for field_name, values in (summary.get("subjects") or {}).items():
        print(f"{field_name}: {', '.join(values)}")
    print(f"allow_localhost: {str(summary['allow_localhost']).lower()}")


def _cmd_authorization_subjects(args) -> int:
    """Report/check every tool's authorization-subject definition."""
    from sentinel.core.subjects import (render_subject_report,
                                        subject_report)
    registry = _registry_for(args)
    report = subject_report(registry)
    if args.markdown:
        print(render_subject_report(registry))
    elif args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"tools: {report['total_tools']}")
        print("tools without a subject definition: "
              f"{len(report['missing_subjects'])}"
              + (f" ({', '.join(report['missing_subjects'])})"
                 if report["missing_subjects"] else ""))
        for subject_type, count in report["tools_by_subject_type"].items():
            print(f"{subject_type}: {count} tool(s)")
    return 1 if report["missing_subjects"] else 0


def _wizard(input_fn=None) -> int:
    """Friendly first-run menu for bare ``sentinel`` on a TTY."""
    ask = input_fn or input
    print("N0PERM SENTINEL - authorized security assessment")
    print("  1) Assess a target (one command, scope auto-created)")
    print("  2) Open the dashboard")
    print("  3) List tools")
    print("  4) Tool health check")
    print("  5) Exit")
    while True:
        try:
            choice = str(ask("Choose [1-5]: ")).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice == "1":
            try:
                target = str(ask("Target domain (e.g. example.com): ")).strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            if not target:
                print("No target entered.")
                continue
            return main(["assess", target])
        if choice == "2":
            return main(["dashboard"])
        if choice == "3":
            return main(["list-tools"])
        if choice == "4":
            return main(["health"])
        if choice in ("5", "q", "quit", "exit"):
            return 0
        print("Please enter 1, 2, 3, 4 or 5.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="N0PERM SENTINEL - scope-gated security assessment toolkit")
    sub = parser.add_subparsers(dest="command", required=False)

    def _add_llm_args(p):
        p.add_argument("--llm", action="store_true",
                       help="use the configured LLM advisor to reorder "
                            "rule-approved options only (default: "
                            "rule-only, no key needed)")
        p.add_argument("--llm-config", default=None,
                       help="LLM config JSON file (default: env + "
                            "auto-discover ./sentinel-llm.json)")

    p = sub.add_parser("list-tools", help="list registered tools")
    p.add_argument("--category", default=None)
    p.add_argument("--plugins", default=None, help="plugins directory")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_list_tools)

    p = sub.add_parser("check-capabilities",
                       help="show which tools/binaries are available")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_check_capabilities)

    p = sub.add_parser("analyze", help="classify a target (offline)")
    p.add_argument("target")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_analyze)

    p = sub.add_parser("run", help="run one tool against an in-scope target")
    p.add_argument("tool")
    p.add_argument("--target", default=None)
    p.add_argument("--param", action="append", type=_param_arg, default=[],
                   metavar="KEY=VALUE",
                   help="tool parameter (repeatable); true/false and "
                        "integers are coerced")
    p.add_argument("--scope", default=None, help="scope JSON file "
                   "(default: auto-discover ./scope.json or "
                   "~/.sentinel/scope.json)")
    p.add_argument("--db", default=None, help="evidence SQLite database")
    p.add_argument("--plugins", default=None, help="plugins directory")
    p.add_argument("--approve-intrusive", action="store_true",
                   help="interactive per-action confirmation for intrusive tools (prompt per exact operation; never a blanket grant)")
    p.add_argument("--approval-id", default=None,
                   help="single-use per-action approval ID for one exact "
                        "intrusive operation (see sentinel approvals)")
    p.add_argument("--assessment-id", default=None,
                   help="assessment ID approvals are bound to "
                        "(default: scope engagement)")
    p.add_argument("--dns-guard", action="store_true",
                   help="legacy no-op: DNS validation is mandatory and cannot be disabled")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_run)

    p = sub.add_parser("workflow", help="run a workflow against a target")
    p.add_argument("name")
    p.add_argument("--target", required=True)
    p.add_argument("--scope", default=None, help="scope JSON file "
                   "(default: auto-discover ./scope.json or "
                   "~/.sentinel/scope.json)")
    p.add_argument("--db", default=None, help="evidence SQLite database")
    p.add_argument("--plugins", default=None, help="plugins directory")
    p.add_argument("--approve-intrusive", action="store_true",
                   help="interactive per-action confirmation for intrusive tools (prompt per exact operation; never a blanket grant)")
    p.add_argument("--approval-id", default=None,
                   help="single-use per-action approval ID for one exact "
                        "intrusive operation (see sentinel approvals)")
    p.add_argument("--assessment-id", default=None,
                   help="assessment ID approvals are bound to "
                        "(default: scope engagement)")
    p.add_argument("--dns-guard", action="store_true",
                   help="legacy no-op: DNS validation is mandatory and cannot be disabled")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_workflow)

    p = sub.add_parser("report", help="render a report from an evidence DB")
    p.add_argument("--db", required=True, help="evidence SQLite database")
    p.add_argument("--format", choices=["json", "md", "html", "sarif", "csv", "pdf", "summary",
                             "consultancy", "consultancy-html", "consultancy-csv"], default="md")
    p.add_argument("--out", default=None, help="write to file instead of stdout")
    p.add_argument("--engagement", default="",
                   help="engagement label for the report header")
    p.set_defaults(func=_cmd_report)

    p = sub.add_parser("dashboard", help="serve the local web dashboard")
    p.add_argument("--scope", default=None, help="scope JSON file "
                                                  "(default: deny-all)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--db", default=None, help="evidence SQLite database")
    p.set_defaults(func=_cmd_dashboard)

    p = sub.add_parser("agent", help="run an autonomous assessment agent")
    p.add_argument("profile", help="recon|web|cloud|active-directory|forensics")
    p.add_argument("--target", required=True)
    p.add_argument("--scope", default=None, help="scope JSON file "
                   "(default: auto-discover ./scope.json or "
                   "~/.sentinel/scope.json)")
    p.add_argument("--db", default=None, help="evidence SQLite database")
    p.add_argument("--budget", type=int, default=25)
    p.add_argument("--approve-intrusive", action="store_true",
                   help="interactive per-action confirmation for intrusive tools (prompt per exact operation; never a blanket grant)")
    p.add_argument("--approval-id", default=None,
                   help="single-use per-action approval ID for one exact "
                        "intrusive operation (see sentinel approvals)")
    p.add_argument("--assessment-id", default=None,
                   help="assessment ID approvals are bound to "
                        "(default: scope engagement)")
    p.add_argument("--plugins", default=None, help="plugins directory")
    _add_llm_args(p)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_agent)

    p = sub.add_parser("health", help="tool health: missing/broken/outdated")
    p.add_argument("--plugins", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_health)

    p = sub.add_parser(
        "verify-tools",
        help="verify tools: Implemented / Fixture-tested / "
             "Real-binary-verified (safe localhost probes only)")
    p.add_argument("--tool", action="append", default=[],
                   help="verify only this tool (repeatable)")
    p.add_argument("--category", default=None)
    p.add_argument("--records", default=None,
                   help="verification records JSON "
                        "(default: ~/.sentinel/verification.json)")
    p.add_argument("--no-persist", action="store_true",
                   help="do not persist verification records")
    p.add_argument("--matrix", default=None, metavar="PATH",
                   help="write the verification matrix markdown "
                        "(e.g. docs/VERIFICATION-MATRIX.md)")
    p.add_argument("--timeout", type=float, default=5.0,
                   help="per-probe timeout seconds")
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--fixture-only", action="store_true",
                   help="fixture checks only; caps status at "
                        "fixture-tested")
    p.add_argument("--no-safe-execution", action="store_true",
                   help="skip safe local-lab execution probes")
    p.add_argument("--plugins", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_verify_tools)

    p = sub.add_parser("orchestrate",
                       help="run the 12-agent orchestrator on an objective")
    p.add_argument("--objective", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--scope", default=None, help="scope JSON file "
                   "(default: auto-discover ./scope.json or "
                   "~/.sentinel/scope.json)")
    p.add_argument("--db", default=None)
    p.add_argument("--budget", type=int, default=50)
    p.add_argument("--param", action="append", type=_param_arg, default=[],
                   metavar="KEY=VALUE")
    p.add_argument("--approve-intrusive", action="store_true",
                   help="interactive per-action confirmation for intrusive tools (prompt per exact operation; never a blanket grant)")
    p.add_argument("--approval-id", default=None,
                   help="single-use per-action approval ID for one exact "
                        "intrusive operation (see sentinel approvals)")
    p.add_argument("--assessment-id", default=None,
                   help="assessment ID approvals are bound to "
                        "(default: scope engagement)")
    p.add_argument("--dns-guard", action="store_true",
                   help="legacy no-op: DNS validation is mandatory and cannot be disabled")
    p.add_argument("--plugins", default=None)
    _add_llm_args(p)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_orchestrate)

    p = sub.add_parser("intel", help="vulnerability intelligence")
    intel_sub = p.add_subparsers(dest="intel_command", required=True)
    pe = intel_sub.add_parser(
        "enrich", help="enrich findings (CVE/EPSS/KEV/OSV)")
    pe.add_argument("--db", required=True)
    pe.add_argument("--online", action="store_true",
                    help="allow live NVD/EPSS/KEV/OSV lookups "
                         "(default: cache-only/offline)")
    pe.add_argument("--cache-dir", default=None)
    pe.add_argument("--track-lifecycle", action="store_true",
                    help="register enriched findings in the lifecycle "
                         "store (same --db) and apply stored statuses")
    pe.add_argument("--json", action="store_true")
    pe.set_defaults(func=_cmd_intel)
    ps = intel_sub.add_parser("status", help="set finding lifecycle status")
    ps.add_argument("finding_id")
    ps.add_argument("status")
    ps.add_argument("--db", required=True)
    ps.add_argument("--note", default="")
    ps.set_defaults(func=_cmd_intel)

    p = sub.add_parser(
        "assess",
        help="one-command assessment: confirm authorization, "
             "auto-create scope, assess, write report")
    p.add_argument("target", help="domain you own / are authorized to test")
    p.add_argument("--yes-i-am-authorized", action="store_true",
                   help="confirm authorization non-interactively "
                        "(you own or have written permission)")
    p.add_argument("--workflow", default=None,
                   help="run this workflow instead of the orchestrator")
    p.add_argument("--objective", default=None,
                   help="orchestrator objective (default: assess TARGET)")
    p.add_argument("--scope", default=None, help="scope JSON file "
                   "(default: auto-discover or create ./scope.json)")
    p.add_argument("--db", default=None, help="evidence SQLite database "
                   "(default: sentinel.db)")
    p.add_argument("--report", default=None,
                   help="report path (default: sentinel-report.md)")
    p.add_argument("--budget", type=int, default=50)
    p.add_argument("--approve-intrusive", action="store_true",
                   help="interactive per-action confirmation for intrusive tools (prompt per exact operation; never a blanket grant)")
    p.add_argument("--approval-id", default=None,
                   help="single-use per-action approval ID for one exact "
                        "intrusive operation (see sentinel approvals)")
    p.add_argument("--assessment-id", default=None,
                   help="assessment ID approvals are bound to "
                        "(default: scope engagement)")
    p.add_argument("--dns-guard", action="store_true",
                   help="legacy no-op: DNS validation is mandatory and cannot be disabled")
    p.add_argument("--plugins", default=None, help="plugins directory")
    _add_llm_args(p)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_assess)

    p = sub.add_parser("scope", help="manage the scope file (no manual JSON)")
    scope_sub = p.add_subparsers(dest="scope_command", required=True)
    for name, help_text in (
            ("init", "create scope file authorizing a domain"),
            ("add", "add a domain to the scope file"),
            ("remove", "remove a domain from the scope file")):
        sp = scope_sub.add_parser(name, help=help_text)
        sp.add_argument("domain")
        sp.add_argument("--scope", default=None, help="scope JSON file")
        sp.set_defaults(func=_cmd_scope)
    sp = scope_sub.add_parser("list", help="show the current scope")
    sp.add_argument("--scope", default=None, help="scope JSON file")
    sp.set_defaults(func=_cmd_scope)
    for name, help_text in (
            ("add-subject", "declare a subject (cloud_accounts, "
                            "usernames, local_artifacts, ...)"),
            ("remove-subject", "remove a declared subject")):
        sp = scope_sub.add_parser(name, help=help_text)
        sp.add_argument("field", help="subject field or type, e.g. "
                                      "cloud_accounts / cloud_account")
        sp.add_argument("value", help="subject value to declare")
        sp.add_argument("--scope", default=None, help="scope JSON file")
        sp.set_defaults(func=_cmd_scope)

    p = sub.add_parser(
        "authorization-subjects",
        help="report/check every tool's authorization subjects "
             "(exit 1 if any tool lacks a definition)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--markdown", action="store_true",
                   help="print the full Markdown report")
    p.add_argument("--plugins", default=None,
                   help="directory of plugin packages to include")
    p.set_defaults(func=_cmd_authorization_subjects)

    p = sub.add_parser(
        "llm", help="multi-provider LLM advisor: list/status/test "
                    "(keys are never printed)")
    llm_sub = p.add_subparsers(dest="llm_command", required=True)
    for name, help_text in (
            ("list", "list providers and masked configuration state"),
            ("status", "show selected provider/roles/fallback/budgets"),
            ("test", "connection/health test (no token spend)")):
        sp = llm_sub.add_parser(name, help=help_text)
        sp.add_argument("--config", default=None,
                        help="LLM config JSON file")
        sp.add_argument("--json", action="store_true")
        if name == "test":
            sp.add_argument("--provider", default=None,
                            help="provider to test (default: primary)")
            sp.add_argument("--role", default=None,
                            choices=["orchestrator", "specialist"],
                            help="test the provider configured for a role")
            sp.add_argument("--all", action="store_true",
                            help="test primary + fallback chain")
            sp.add_argument("--timeout", type=float, default=None,
                            help="health-check timeout in seconds")
        sp.set_defaults(func=_cmd_llm)

    p = sub.add_parser(
        "approvals",
        help="per-action intrusive approvals (operator token required)")
    appr_sub = p.add_subparsers(dest="approvals_command", required=True)
    for name, help_text in (
            ("list", "list approval records"),
            ("show", "show one approval record + audit trail"),
            ("approve", "approve one exact pending operation"),
            ("reject", "reject/revoke one approval")):
        sp = appr_sub.add_parser(name, help=help_text)
        if name != "list":
            sp.add_argument("approval_id")
        else:
            sp.add_argument("--status", default=None,
                            choices=["pending", "approved", "rejected",
                                     "expired", "consumed"])
            sp.add_argument("--limit", type=int, default=100)
        if name in ("approve", "reject"):
            sp.add_argument("--note", default="")
        sp.add_argument("--db", default=None,
                        help="evidence/approvals SQLite database")
        sp.add_argument("--approval-db", default=None,
                        help="approvals SQLite database (overrides --db)")
        sp.add_argument("--operator-token", default=None,
                        help="operator token (or SENTINEL_OPERATOR_TOKEN)")
        sp.add_argument("--operator", default=None,
                        help="expected operator identity")
        sp.add_argument("--json", action="store_true")
        sp.set_defaults(func=_cmd_approvals)
    sp = appr_sub.add_parser(
        "add-operator",
        help="register/rotate an operator (first one needs no token; "
             "later ones need an existing operator token)")
    sp.add_argument("operator_id")
    sp.add_argument("--token", default=None,
                    help="operator token to store hashed "
                         "(default: generate and print once)")
    sp.add_argument("--db", default=None)
    sp.add_argument("--approval-db", default=None)
    sp.add_argument("--operator-token", default=None,
                    help="existing operator token (after bootstrap)")
    sp.add_argument("--operator", default=None)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_approvals)

    p = sub.add_parser("serve", help="serve the MCP server on stdio")
    p.add_argument("--scope", default=None, help="scope JSON file "
                                                  "(default: deny-all)")
    p.set_defaults(func=_cmd_serve)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    if argv is not None and len(argv) == 0:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return _wizard()
        parser.print_help()
        return 0
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse usage error (2) or --help (0)
        return int(exc.code or 0)
    if getattr(args, "func", None) is None:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return _wizard()
        parser.print_help()
        return 0
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        _err(str(exc))
        return 1
    except (ValueError, OSError) as exc:
        _err(str(exc))
        return 1
    except BrokenPipeError:
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
