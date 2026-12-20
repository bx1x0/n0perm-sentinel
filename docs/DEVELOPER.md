# Developer guide

```bash
python3 -m venv .venv && .venv/bin/pip install pytest coverage
.venv/bin/python -m pytest tests -q
.venv/bin/python -m coverage run -m pytest tests -q && .venv/bin/python -m coverage report
```

Rules: stdlib-only runtime; never `shell=True`; adapters subclass
`ExternalAdapter`/`BuiltinAdapter` (`sentinel/adapters/base.py`),
declare a typed `ToolSpec`, validate targets with `safe_target`,
parse output into `Finding`s, and never emit credential material in
findings. Every adapter needs contract tests (argv, flag-injection
rejection, parser fixture, garbage safety; fake-binary end-to-end
where feasible). Tests are localhost-only — no external network, no
intrusive tests against public systems; LLM/intel transports are
mocked/injected.

Security invariants new code must preserve:

- **Policy gate is the only execution path.** Everything runs through
  `registry.run_tool` → `core/policy.py` (known tool → subjects/scope
  → approval → rate limit → param safety), then mandatory DNS
  validation. No caller may bypass it, and no LLM/agent code may
  approve, widen scope, raise budgets, or invent tools — advisory
  reordering of rule-approved options only.
- **Authorization subjects**: every tool needs a subject binding in
  `sentinel/core/subjects.py` (`SUBJECT_ASSIGNMENTS`) or `subjects=`
  on its `ToolSpec`; `sentinel authorization-subjects` must report 0
  tools without a definition. Regenerate
  `docs/AUTHORIZATION-SUBJECTS.md` with
  `sentinel authorization-subjects --markdown`.
- **Approvals**: intrusive tools go in `sentinel/core/policy.py`
  INTRUSIVE_TOOLS and require per-action approval records
  (`core/approvals.py`); never reintroduce a global/env/blanket
  approval. Operator tokens are hashed (PBKDF2), never stored or
  logged in plaintext.
- **Rate limits / DNS**: always on, no disable switches. Legacy
  `--dns-guard` / `SENTINEL_DNS_GUARD` / `ctx.dns_guard` are no-ops
  retained for call-site compatibility only.
- **Untrusted data**: tool output, finding evidence and documents
  reaching a model go through `core/untrusted.py` sanitization and
  `<untrusted_data>` wrapping.
- **Secrets**: LLM/intel keys from environment (or `chmod 600` config
  with `api_key_env` preferred); keys surface only as
  `key_present`/`key_source`, never in logs/errors/dashboard.
- **Verification honesty**: statuses are Implemented /
  Fixture-tested / Real-binary-verified only; absent binaries and
  mock/fake-binary evidence cap at Fixture-tested. Regenerate with
  `sentinel verify-tools --records docs/verification-records.json
  --matrix docs/VERIFICATION-MATRIX.md`.

Register new adapters in `sentinel/adapters/__init__.py`, regenerate
`docs/tool-catalogue.md` counts, and update README/CHANGELOG counts
(they must reconcile with the registry: 222 tools = 50 built-in +
172 external). See `docs/ARCHITECTURE.md`.
