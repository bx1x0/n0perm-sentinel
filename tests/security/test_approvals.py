"""per-action approvals + operator authentication.

Covers the approval lifecycle (request/approve/reject/expire/consume),
single-use replay rejection, canonical binding mismatch (tool / target
/ params / assessment), operator token auth (hashed storage), the
removal of global env/flag approval at CLI/MCP/dashboard entrypoints,
interactive per-action confirmation, and the MCP/dashboard pending
approval -> approve -> retry-with-ID flow.
"""
import http.client
import io
import json
import re
import threading

import pytest

from sentinel import cli
from sentinel.core.approvals import (
    ApprovalError, ApprovalExpiredError, ApprovalStore,
    BindingMismatchError, InteractiveApprover,
    InvalidApprovalTransitionError, hash_operator_token,
    operation_hash, operator_identity_for_token, verify_operator_token,
    warn_if_global_approval_env,
)
from sentinel.core.context import ExecutionContext
from sentinel.core.models import ParamSpec, ToolResult, ToolSpec
from sentinel.core.policy import PolicyEngine
from sentinel.core.registry import Registry
from sentinel.core.scope import Scope

TARGET = "http://127.0.0.1/"
PARAMS = {"target": TARGET}
SCOPE = Scope(allow_localhost=True, engagement="eng-1")


class StubIntrusive:
    """Builtin sqlmap stand-in (intrusive by name, executes locally)."""

    def __init__(self, name="sqlmap"):
        self.spec = ToolSpec(
            name=name, category="web", description="stub", kind="builtin",
            network=True, target_param="target",
            params=[ParamSpec("target", "string", True),
                    ParamSpec("level", "integer", False, 1)])
        self.calls = []

    def execute(self, ctx, params):
        self.calls.append(dict(params))
        return ToolResult(tool=self.spec.name,
                          target=str(params.get("target", "")), ok=True)


def make_registry():
    registry = Registry()
    stub = StubIntrusive()
    registry.register(stub)
    return registry, stub


def store_ctx(store, **kw):
    return ExecutionContext(
        SCOPE, require_approval=True, approval_store=store,
        assessment_id="eng-1", requesting_agent="test", **kw)


@pytest.fixture
def store(tmp_path):
    return ApprovalStore(str(tmp_path / "approvals.db"))


def request_and_approve(store, params=None, target=TARGET,
                        assessment_id="eng-1", operator="alice"):
    record = store.request_approval(
        "sqlmap", target, params or {"target": target, "level": 1},
        assessment_id=assessment_id, requesting_agent="test")
    return store.approve(record.id, operator)


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------

def test_lifecycle_request_approve_consume_audit(store):
    record = store.request_approval(
        "sqlmap", TARGET, {"target": TARGET, "level": 1},
        assessment_id="eng-1", risk_class="intrusive",
        requesting_agent="agent-x")
    assert record.id.startswith("appr_")
    assert record.status == "pending"
    assert record.tool == "sqlmap" and record.target == TARGET
    assert record.subject == TARGET
    assert record.assessment_id == "eng-1"
    assert record.risk_class == "intrusive"
    assert record.requesting_agent == "agent-x"
    assert record.operator_identity is None
    assert record.created_at and record.expires_at > record.created_at
    assert "sqlmap" in record.operation and TARGET in record.operation
    assert record.operation_hash == operation_hash(
        "sqlmap", TARGET, {"target": TARGET, "level": 1}, "eng-1")

    approved = store.approve(record.id, "alice", note="lab target")
    assert approved.status == "approved"
    assert approved.operator_identity == "alice"
    assert approved.decided_at

    consumed = store.consume(record.id, "sqlmap", TARGET,
                             {"target": TARGET, "level": 1},
                             assessment_id="eng-1")
    assert consumed.status == "consumed" and consumed.consumed_at
    assert store.get(record.id).status == "consumed"

    events = [e["event"] for e in store.audit_events(record.id)]
    assert events == ["requested", "approved", "consumed"]
    actors = [e["actor"] for e in store.audit_events(record.id)]
    assert actors[1] == "alice"


def test_reject_and_invalid_transitions(store):
    record = store.request_approval("hydra", TARGET, PARAMS)
    rejected = store.reject(record.id, "bob", note="not this week")
    assert rejected.status == "rejected"
    assert rejected.operator_identity == "bob"
    with pytest.raises(InvalidApprovalTransitionError):
        store.approve(record.id, "alice")
    with pytest.raises(ApprovalError):
        store.consume(record.id, "hydra", TARGET, PARAMS)
    events = [e["event"] for e in store.audit_events(record.id)]
    assert events == ["requested", "rejected"]

    approved = request_and_approve(store)
    with pytest.raises(InvalidApprovalTransitionError):
        store.approve(approved.id, "alice")  # already approved
    # Rejecting an approved-but-unconsumed approval revokes it.
    assert store.reject(approved.id, "alice").status == "rejected"
    with pytest.raises(ApprovalError):
        store.consume(approved.id, "sqlmap", TARGET,
                      {"target": TARGET, "level": 1},
                      assessment_id="eng-1")


def test_decide_requires_operator_identity(store):
    record = store.request_approval("sqlmap", TARGET, PARAMS)
    with pytest.raises(ApprovalError):
        store.approve(record.id, "")
    with pytest.raises(ApprovalError):
        store.approve("appr_missing", "alice")
    assert store.get(record.id).status == "pending"


def test_persistence_across_store_instances(tmp_path):
    path = str(tmp_path / "approvals.db")
    first = ApprovalStore(path)
    record = first.request_approval("sqlmap", TARGET, PARAMS,
                                    assessment_id="eng-1")
    first.approve(record.id, "alice")
    first.close()
    second = ApprovalStore(path)
    assert second.get(record.id).status == "approved"
    assert second.consume(record.id, "sqlmap", TARGET, PARAMS,
                          assessment_id="eng-1").status == "consumed"
    second.close()


def test_request_dedupes_identical_pending(store):
    one = store.request_approval("sqlmap", TARGET, PARAMS,
                                 assessment_id="eng-1")
    two = store.request_approval("sqlmap", TARGET, PARAMS,
                                 assessment_id="eng-1")
    assert one.id == two.id
    other = store.request_approval("sqlmap", "http://127.0.0.1/other",
                                   {"target": "http://127.0.0.1/other"},
                                   assessment_id="eng-1")
    assert other.id != one.id
    assert len(store.list(status="pending")) == 2


def test_secret_params_redacted_but_hash_bound(store):
    params = {"target": TARGET, "password": "hunter2"}
    record = store.request_approval("hydra", TARGET, params)
    assert "hunter2" not in json.dumps(record.to_dict())
    assert "redacted" in record.params["password"]
    store.approve(record.id, "alice")
    with pytest.raises(BindingMismatchError):
        store.consume(record.id, "hydra", TARGET,
                      {"target": TARGET, "password": "wrong"})
    assert store.consume(record.id, "hydra", TARGET, params).status \
        == "consumed"


# ---------------------------------------------------------------------------
# Expiry + replay + binding
# ---------------------------------------------------------------------------

def test_expiry_enforced(tmp_path):
    clock = [1_000_000.0]
    store = ApprovalStore(str(tmp_path / "a.db"),
                          now_fn=lambda: clock[0], ttl_seconds=60)
    record = store.request_approval("sqlmap", TARGET, PARAMS)
    clock[0] += 61
    assert store.get(record.id).status == "expired"
    with pytest.raises(ApprovalExpiredError):
        store.approve(record.id, "alice")

    record2 = store.request_approval("sqlmap", TARGET, PARAMS)
    store.approve(record2.id, "alice")
    clock[0] += 61
    with pytest.raises(ApprovalExpiredError):
        store.consume(record2.id, "sqlmap", TARGET, PARAMS)
    assert store.get(record2.id).status == "expired"
    events = [e["event"] for e in store.audit_events(record2.id)]
    assert "expired" in events


def test_replay_rejected(store):
    approved = request_and_approve(store)
    params = {"target": TARGET, "level": 1}
    store.consume(approved.id, "sqlmap", TARGET, params,
                  assessment_id="eng-1")
    with pytest.raises(ApprovalError, match="already consumed"):
        store.consume(approved.id, "sqlmap", TARGET, params,
                      assessment_id="eng-1")
    with pytest.raises(ApprovalError, match="already consumed"):
        store.validate(approved.id, "sqlmap", TARGET, params,
                       assessment_id="eng-1")


@pytest.mark.parametrize("tool,target,params,assessment", [
    ("hydra", TARGET, {"target": TARGET, "level": 1}, "eng-1"),
    ("sqlmap", "http://127.0.0.1/other",
     {"target": "http://127.0.0.1/other", "level": 1}, "eng-1"),
    ("sqlmap", TARGET, {"target": TARGET, "level": 5}, "eng-1"),
    ("sqlmap", TARGET, {"target": TARGET, "level": 1}, "eng-2"),
    ("sqlmap", TARGET, {"target": TARGET}, "eng-1"),
])
def test_binding_mismatch_denied_and_not_burned(store, tool, target,
                                               params, assessment):
    approved = request_and_approve(store)
    with pytest.raises(BindingMismatchError):
        store.consume(approved.id, tool, target, params,
                      assessment_id=assessment)
    # Mismatch is audit-logged and does not burn the approval.
    assert store.get(approved.id).status == "approved"
    events = [e["event"] for e in store.audit_events(approved.id)]
    assert "binding_mismatch" in events
    assert store.consume(approved.id, "sqlmap", TARGET,
                         {"target": TARGET, "level": 1},
                         assessment_id="eng-1").status == "consumed"


def test_pending_approval_cannot_be_consumed(store):
    record = store.request_approval("sqlmap", TARGET, PARAMS,
                                    assessment_id="eng-1")
    with pytest.raises(ApprovalError, match="pending"):
        store.consume(record.id, "sqlmap", TARGET, PARAMS,
                      assessment_id="eng-1")


# ---------------------------------------------------------------------------
# Operator authentication
# ---------------------------------------------------------------------------

def test_operator_token_hashed_storage(store, tmp_path):
    token = store.register_operator("alice", token="correct horse")
    assert token == "correct horse"
    assert store.verify_operator("alice", "correct horse")
    assert not store.verify_operator("alice", "wrong")
    assert not store.verify_operator("mallory", "correct horse")
    assert store.authenticate_operator("correct horse") == "alice"
    assert store.authenticate_operator("wrong") is None
    assert store.authenticate_operator("") is None
    # Plaintext never lands in the DB file; salted hash does.
    store.close()
    raw = b"".join(f.read_bytes() for f in tmp_path.glob("approvals.db*"))
    assert b"correct horse" not in raw
    assert b"sentinel-op-v1" in raw
    # Rotation invalidates the old token.
    store.register_operator("alice", token="new token")
    assert not store.verify_operator("alice", "correct horse")
    assert store.verify_operator("alice", "new token")


def test_operator_token_hash_helpers():
    stored = hash_operator_token("tok", salt=b"0123456789abcdef")
    assert stored.startswith("sentinel-op-v1$")
    assert verify_operator_token("tok", stored)
    assert not verify_operator_token("tok2", stored)
    assert not verify_operator_token("tok", "garbage")
    assert not verify_operator_token("", stored)
    # Same token, different salts -> different stored hashes.
    assert hash_operator_token("tok") != hash_operator_token("tok")


def test_operator_env_hash_fallback(store, monkeypatch):
    monkeypatch.setenv("SENTINEL_OPERATOR_TOKEN_HASH",
                       hash_operator_token("env-token"))
    monkeypatch.setenv("SENTINEL_OPERATOR_ID", "env-operator")
    assert operator_identity_for_token(store, "env-token") \
        == "env-operator"
    assert operator_identity_for_token(store, "nope") is None


# ---------------------------------------------------------------------------
# Policy / registry gate
# ---------------------------------------------------------------------------

def test_policy_store_mode_pending_then_consume_once(store):
    registry, stub = make_registry()
    ctx = store_ctx(store)
    result = registry.run_tool("sqlmap", ctx, dict(PARAMS))
    assert not result.ok and stub.calls == []
    match = re.search(r"pending approval (appr_[0-9a-f]+)", result.error)
    assert match, result.error
    approval_id = match.group(1)
    assert "sentinel approvals approve" in result.error

    # Retry without ID: same pending record, still denied.
    again = registry.run_tool("sqlmap", ctx, dict(PARAMS))
    assert approval_id in again.error and stub.calls == []

    store.approve(approval_id, "alice")
    # Approved but ID not presented: still denied (must present ID).
    assert not registry.run_tool("sqlmap", ctx, dict(PARAMS)).ok
    assert stub.calls == []

    ctx.approval_id = approval_id
    result = registry.run_tool("sqlmap", ctx, dict(PARAMS))
    assert result.ok and len(stub.calls) == 1
    assert store.get(approval_id).status == "consumed"

    # Replay of the same ID is rejected.
    replay = registry.run_tool("sqlmap", ctx, dict(PARAMS))
    assert not replay.ok and "already consumed" in replay.error
    assert len(stub.calls) == 1


def test_policy_binding_mismatch_via_registry(store):
    registry, stub = make_registry()
    approved = request_and_approve(store)  # level=1 bound
    ctx = store_ctx(store, approval_id=approved.id)
    result = registry.run_tool(
        "sqlmap", ctx, {"target": TARGET, "level": 5})
    assert not result.ok and "different operation" in result.error
    assert stub.calls == []
    # Exact operation still works afterwards.
    assert registry.run_tool("sqlmap", ctx, dict(PARAMS)).ok


def test_policy_bare_true_callback_not_sufficient_in_store_mode(store):
    registry, stub = make_registry()
    ctx = store_ctx(store, approval_callback=lambda tool, params: True)
    result = registry.run_tool("sqlmap", ctx, dict(PARAMS))
    assert not result.ok and stub.calls == []
    assert "per-action" in result.error


def test_policy_library_backcompat_without_store():
    # Documented legacy contract: no approval store -> exact-True callback.
    registry, stub = make_registry()
    ctx = ExecutionContext(SCOPE, require_approval=True,
                           approval_callback=lambda tool, params: True)
    assert registry.run_tool("sqlmap", ctx, dict(PARAMS)).ok
    ctx2 = ExecutionContext(SCOPE, require_approval=True)
    assert not registry.run_tool("sqlmap", ctx2, dict(PARAMS)).ok
    # require_approval=False default: scope still enforced.
    ctx3 = ExecutionContext(Scope())  # deny-all scope
    result = registry.run_tool("sqlmap", ctx3, dict(PARAMS))
    assert not result.ok and "out of scope" in result.error


def test_policy_decision_carries_approval_fields(store):
    spec = StubIntrusive().spec
    engine = PolicyEngine(scope=SCOPE, approval_store=store,
                          assessment_id="eng-1", requesting_agent="test")
    decision = engine.decision(spec, {"target": TARGET, "level": 1})
    assert not decision.allowed
    assert decision.approval_id and decision.approval_status == "pending"
    assert decision.to_dict()["approval_id"] == decision.approval_id
    store.approve(decision.approval_id, "alice")
    allowed = engine.decision(
        spec, {"target": TARGET, "level": 1},
        approval_id=decision.approval_id)
    assert allowed.allowed and allowed.approval_status == "consumed"
    assert "approval_consumed" in allowed.checks


def test_scope_enforced_before_approval_creation(store):
    registry, stub = make_registry()
    ctx = store_ctx(store)
    result = registry.run_tool("sqlmap", ctx,
                               {"target": "http://example.com/"})
    assert not result.ok and "out of scope" in result.error
    assert store.list() == []  # no pending approval for out-of-scope


# ---------------------------------------------------------------------------
# Interactive approver (--approve-intrusive semantics)
# ---------------------------------------------------------------------------

def test_interactive_approver_yes_creates_approves_consumes(store):
    registry, stub = make_registry()
    prompts = []
    approver = InteractiveApprover(
        store, "alice", assessment_id="eng-1", requesting_agent="cli",
        input_fn=lambda prompt: prompts.append(prompt) or "y",
        output_fn=lambda text: None, is_tty=True)
    ctx = store_ctx(store, approval_callback=approver.policy_callback)
    result = registry.run_tool("sqlmap", ctx, dict(PARAMS))
    assert result.ok and len(stub.calls) == 1 and len(prompts) == 1
    records = store.list()
    assert len(records) == 1 and records[0].status == "consumed"
    assert records[0].operator_identity == "alice"
    # Second identical run prompts again (no blanket grant).
    assert registry.run_tool("sqlmap", ctx, dict(PARAMS)).ok
    assert len(prompts) == 2 and len(store.list()) == 2


def test_interactive_approver_no_rejects_and_audits(store):
    registry, stub = make_registry()
    approver = InteractiveApprover(
        store, "alice", assessment_id="eng-1",
        input_fn=lambda prompt: "n", output_fn=lambda text: None,
        is_tty=True)
    ctx = store_ctx(store, approval_callback=approver.policy_callback)
    result = registry.run_tool("sqlmap", ctx, dict(PARAMS))
    assert not result.ok and stub.calls == []
    records = store.list()
    assert len(records) == 1 and records[0].status == "rejected"
    assert records[0].operator_identity == "alice"


def test_interactive_approver_non_tty_creates_pending(store):
    registry, stub = make_registry()
    approver = InteractiveApprover(
        store, "alice", assessment_id="eng-1",
        input_fn=lambda prompt: "y", output_fn=lambda text: None,
        is_tty=False)
    ctx = store_ctx(store, approval_callback=approver.policy_callback)
    result = registry.run_tool("sqlmap", ctx, dict(PARAMS))
    assert not result.ok and stub.calls == []
    assert "pending approval" in result.error
    assert store.list()[0].status == "pending"
    assert approver.agent_callback("sqlmap", dict(PARAMS)) is False


def test_interactive_agent_consent_then_policy_record(store):
    # Agent layer prompts on raw params; policy binds validated params.
    registry, stub = make_registry()
    prompts = []
    approver = InteractiveApprover(
        store, "alice", assessment_id="eng-1",
        input_fn=lambda prompt: prompts.append(prompt) or "yes",
        output_fn=lambda text: None, is_tty=True)
    assert approver.agent_callback("sqlmap", dict(PARAMS)) is True
    ctx = store_ctx(store, approval_callback=approver.policy_callback)
    assert registry.run_tool("sqlmap", ctx, dict(PARAMS)).ok
    assert len(prompts) == 1  # consent reused, no second prompt
    assert store.list()[0].status == "consumed"


# ---------------------------------------------------------------------------
# Env-global approval removed (MCP + dashboard + warning)
# ---------------------------------------------------------------------------

def test_env_global_approval_warns_and_is_ignored(monkeypatch, capsys):
    monkeypatch.setenv("SENTINEL_APPROVE_INTRUSIVE", "1")
    assert warn_if_global_approval_env(force=True) is True
    assert "no longer" in capsys.readouterr().err
    monkeypatch.delenv("SENTINEL_APPROVE_INTRUSIVE")
    assert warn_if_global_approval_env(force=True) is False


def _mcp_call(registry, scope, store, messages):
    from sentinel.mcp.server import serve_stdio
    instream = io.StringIO("".join(json.dumps(m) + "\n" for m in messages))
    outstream = io.StringIO()
    serve_stdio(registry=registry, scope=scope, instream=instream,
                outstream=outstream, approval_store=store)
    responses = [json.loads(line)
                 for line in outstream.getvalue().splitlines() if line]
    return [json.loads(r["result"]["content"][0]["text"])
            for r in responses]


def test_mcp_pending_flow_and_env_no_longer_approves(store, monkeypatch):
    monkeypatch.setenv("SENTINEL_APPROVE_INTRUSIVE", "1")
    registry, stub = make_registry()
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "sqlmap", "arguments": dict(PARAMS)}}
    (payload,) = _mcp_call(registry, SCOPE, store, [call])
    assert stub.calls == []
    assert payload["approval_status"] == "pending"
    approval_id = payload["approval_id"]
    assert "sentinel approvals approve" in \
        payload["approval_instructions"]

    # Retry before decision: still pending, no execution.
    retry = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "sqlmap",
                        "arguments": {**PARAMS,
                                      "approval_id": approval_id}}}
    (payload,) = _mcp_call(registry, SCOPE, store, [retry])
    assert not payload["ok"] and stub.calls == []

    store.register_operator("alice", token="tok")
    assert store.authenticate_operator("tok") == "alice"
    store.approve(approval_id, "alice")
    (payload,) = _mcp_call(registry, SCOPE, store, [retry])
    assert payload["ok"] and len(stub.calls) == 1
    # Replay rejected.
    (payload,) = _mcp_call(registry, SCOPE, store, [retry])
    assert not payload["ok"] and "already consumed" in payload["error"]
    assert len(stub.calls) == 1


def _dashboard_server(store):
    from sentinel.dashboard import make_server
    registry, stub = make_registry()
    server = make_server(registry, SCOPE, host="127.0.0.1", port=0,
                         token="dash-token", approvals_store=store)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, stub, thread


def _dash_post(server, path, body):
    host, port = server.server_address[:2]
    conn = http.client.HTTPConnection(host, port, timeout=10)
    conn.request("POST", path, body=json.dumps(body), headers={
        "Content-Type": "application/json",
        "X-Sentinel-Token": "dash-token"})
    resp = conn.getresponse()
    data = json.loads(resp.read() or b"{}")
    conn.close()
    return resp.status, data


def test_dashboard_pending_flow_and_env_no_longer_approves(
        store, monkeypatch):
    monkeypatch.setenv("SENTINEL_APPROVE_INTRUSIVE", "1")
    server, stub, thread = _dashboard_server(store)
    try:
        status, body = _dash_post(server, "/api/run",
                                  {"tool": "sqlmap", "params": PARAMS})
        assert status == 403 and stub.calls == []
        assert body["approval_status"] == "pending"
        approval_id = body["approval_id"]
        assert "sentinel approvals approve" in \
            body["approval_instructions"]

        store.approve(approval_id, "alice")
        status, body = _dash_post(
            server, "/api/run",
            {"tool": "sqlmap", "params": PARAMS,
             "approval_id": approval_id})
        assert status == 200 and body["ok"] and len(stub.calls) == 1

        status, body = _dash_post(
            server, "/api/run",
            {"tool": "sqlmap", "params": PARAMS,
             "approval_id": approval_id})
        assert status == 403 and "already consumed" in body["error"]
        assert len(stub.calls) == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


# ---------------------------------------------------------------------------
# CLI: approvals commands + flag semantics
# ---------------------------------------------------------------------------

@pytest.fixture
def cli_env(tmp_path, monkeypatch):
    db = str(tmp_path / "evidence.db")
    monkeypatch.setenv("SENTINEL_APPROVAL_DB", str(tmp_path / "appr.db"))
    monkeypatch.delenv("SENTINEL_OPERATOR_TOKEN", raising=False)
    monkeypatch.delenv("SENTINEL_OPERATOR_TOKEN_HASH", raising=False)
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps(
        {"engagement": "eng-1", "domains": [], "ips": [], "cidrs": [],
         "allow_localhost": True}))
    return db, str(scope_file)


def test_cli_approvals_operator_flow(cli_env, capsys):
    db, _scope = cli_env
    # Bootstrap first operator; second needs existing token.
    assert cli.main(["approvals", "add-operator", "alice",
                     "--token", "alice-token", "--db", db]) == 0
    capsys.readouterr()
    assert cli.main(["approvals", "add-operator", "mallory",
                     "--token", "x", "--db", db]) == 1
    capsys.readouterr()
    assert cli.main(["approvals", "add-operator", "bob",
                     "--token", "bob-token", "--db", db,
                     "--operator-token", "alice-token"]) == 0
    capsys.readouterr()

    store = ApprovalStore(db)
    record = store.request_approval(
        "sqlmap", TARGET, {"target": TARGET, "level": 1},
        assessment_id="eng-1", requesting_agent="cli")
    store.close()

    # No / wrong token: denied.
    assert cli.main(["approvals", "list", "--db", db]) == 1
    assert cli.main(["approvals", "approve", record.id, "--db", db,
                     "--operator-token", "wrong"]) == 1
    capsys.readouterr()
    # List + show with token.
    assert cli.main(["approvals", "list", "--db", db, "--json",
                     "--operator-token", "alice-token"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [r["id"] for r in listed] == [record.id]
    assert cli.main(["approvals", "show", record.id, "--db", db,
                     "--operator-token", "alice-token"]) == 0
    assert "requested" in capsys.readouterr().out
    # Approve records the authenticated operator identity.
    assert cli.main(["approvals", "approve", record.id, "--db", db,
                     "--operator-token", "bob-token"]) == 0
    capsys.readouterr()
    check = ApprovalStore(db)
    decided = check.get(record.id)
    assert decided.status == "approved"
    assert decided.operator_identity == "bob"
    check.close()
    # Reject after approve revokes; unknown ID fails.
    assert cli.main(["approvals", "reject", record.id, "--db", db,
                     "--operator-token", "alice-token"]) == 0
    assert cli.main(["approvals", "approve", "appr_nope", "--db", db,
                     "--operator-token", "alice-token"]) == 1
    capsys.readouterr()


def test_cli_run_pending_then_approval_id(cli_env, capsys, monkeypatch):
    db, scope_file = cli_env
    registry, stub = make_registry()
    monkeypatch.setattr(cli, "_load_registry", lambda *a, **k: registry)
    # No flag: pending approval created, nothing executed. (The
    # SENTINEL_APPROVAL_DB env in cli_env keeps approvals out of home;
    # --db co-location is covered by the operator-flow test.)
    code = cli.main(["run", "sqlmap", "--target", TARGET,
                     "--scope", scope_file, "--json"])
    out = json.loads(capsys.readouterr().out)
    assert code == 1 and stub.calls == []
    approval_id = re.search(r"appr_[0-9a-f]+", out["error"]).group(0)

    store = ApprovalStore(cli_env_db(cli_env))
    store.register_operator("alice", token="alice-token")
    store.close()
    assert cli.main(["approvals", "approve", approval_id,
                     "--operator-token", "alice-token"]) == 0
    capsys.readouterr()

    code = cli.main(["run", "sqlmap", "--target", TARGET,
                     "--scope", scope_file, "--json",
                     "--approval-id", approval_id])
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["ok"] and len(stub.calls) == 1
    # Replay via CLI rejected.
    code = cli.main(["run", "sqlmap", "--target", TARGET,
                     "--scope", scope_file, "--json",
                     "--approval-id", approval_id])
    out = json.loads(capsys.readouterr().out)
    assert code == 1 and "already consumed" in out["error"]
    assert len(stub.calls) == 1


def cli_env_db(cli_env):
    import os
    return os.environ["SENTINEL_APPROVAL_DB"]


def test_cli_approve_intrusive_flag_not_sufficient_non_tty(
        cli_env, capsys, monkeypatch):
    _db, scope_file = cli_env
    registry, stub = make_registry()
    monkeypatch.setattr(cli, "_load_registry", lambda *a, **k: registry)
    # pytest stdin is not a TTY: the flag must not blanket-approve.
    code = cli.main(["run", "sqlmap", "--target", TARGET,
                     "--scope", scope_file, "--json",
                     "--approve-intrusive"])
    out = json.loads(capsys.readouterr().out)
    assert code == 1 and stub.calls == []
    assert "pending approval" in out["error"]


def test_cli_env_global_approval_ignored(cli_env, capsys, monkeypatch):
    _db, scope_file = cli_env
    import sentinel.core.approvals as approvals_module
    monkeypatch.setattr(approvals_module, "_warned_global_env", False)
    monkeypatch.setenv("SENTINEL_APPROVE_INTRUSIVE", "1")
    registry, stub = make_registry()
    monkeypatch.setattr(cli, "_load_registry", lambda *a, **k: registry)
    code = cli.main(["run", "sqlmap", "--target", TARGET,
                     "--scope", scope_file, "--json"])
    captured = capsys.readouterr()
    out = json.loads(captured.out)
    assert code == 1 and stub.calls == []
    assert "pending approval" in out["error"]
    assert "SENTINEL_APPROVE_INTRUSIVE" in captured.err
