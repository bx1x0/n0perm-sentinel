# LLM configuration

SENTINEL can use an LLM as an **advisor only**. Deterministic policy
(scope, approval, rate limits, parameter safety) remains the sole
authority: the LLM may only reorder rule-approved options. It cannot
approve intrusive tools, widen scope, raise budgets, or invent tools.
With no provider configured, SENTINEL runs exactly as before in
MCP-only / rule-only mode — no key is ever required.

## Providers

| Provider | Name | Default model | Key env var |
|---|---|---|---|
| OpenAI | `openai` | `gpt-4o-mini` | `OPENAI_API_KEY` |
| Anthropic Claude | `anthropic` (alias `claude`) | `claude-3-5-haiku-latest` | `ANTHROPIC_API_KEY` |
| Google Gemini | `gemini` (alias `google`) | `gemini-2.0-flash` | `GEMINI_API_KEY` or `GOOGLE_API_KEY` |
| Groq | `groq` | `llama-3.3-70b-versatile` | `GROQ_API_KEY` |
| OpenRouter | `openrouter` | `openai/gpt-4o-mini` | `OPENROUTER_API_KEY` |
| Ollama (local) | `ollama` | `llama3.1` | optional `OLLAMA_API_KEY` |
| Custom OpenAI-compatible | `custom` | — (set model + base URL) | `SENTINEL_LLM_CUSTOM_API_KEY` or `CUSTOM_LLM_API_KEY` (optional) |

Aliases: `claude` → anthropic, `google` / `google-gemini` → gemini,
`openai-compatible` → custom. Default base URLs: OpenAI
`https://api.openai.com/v1`, Anthropic `https://api.anthropic.com/v1`,
Gemini `https://generativelanguage.googleapis.com/v1beta`, Groq
`https://api.groq.com/openai/v1`, OpenRouter
`https://openrouter.ai/api/v1`, Ollama `http://127.0.0.1:11434`,
custom has none (must be set).

Keys are sent in headers only (never in URLs), redirects are not
followed, plain-HTTP base URLs are accepted only for loopback, and
key values never appear in logs, errors, status output, or the
dashboard — only `key_present` / `key_source`.

## Quick start

```bash
export OPENAI_API_KEY=...            # or ANTHROPIC_API_KEY, etc.
sentinel llm list                    # providers + masked state
sentinel llm status                  # selection, roles, budgets
sentinel llm test                    # connection test (no token spend)
sentinel llm test --all              # primary + fallback chain
sentinel orchestrate --objective "web assessment" \
  --target https://example.com --scope scope.json --llm
sentinel agent web --target https://example.com --scope scope.json --llm
sentinel assess example.com --llm
```

`--llm` is opt-in. Without it, agents are rule-only even if a key is
present. With it but nothing configured, SENTINEL warns and continues
rule-only.

If no provider is selected explicitly, the first keyed provider found
in the environment (OpenAI, Anthropic, Gemini, Groq, OpenRouter) is
auto-selected. Ollama/custom are never auto-selected.

## Configuration

Environment or a JSON config file discovered at an explicit path
(`--config` / `--llm-config`), then `$SENTINEL_LLM_CONFIG`, then
`./sentinel-llm.json`, then `~/.sentinel/llm.json` (see
`examples/llm.example.json`). An explicitly named file that does not
exist is an error, not silently skipped.

Precedence (highest first): role env > provider env > role file >
provider file section > global env > global file > provider defaults.
A global model/base-url applies only to the primary provider and
never leaks onto fallback providers. Unknown keys anywhere in the
config file are rejected, so typos fail loudly.

### Environment variables (complete)

| Variable | Effect |
|---|---|
| `SENTINEL_LLM_ENABLED` | `0`/`false` forces rule-only mode |
| `SENTINEL_LLM_CONFIG` | Config file path (must exist) |
| `SENTINEL_LLM_PROVIDER` | Primary provider name/alias |
| `SENTINEL_LLM_MODEL` | Primary model override |
| `SENTINEL_LLM_BASE_URL` | Primary base-URL override |
| `SENTINEL_LLM_FALLBACK` | Comma-separated fallback chain, e.g. `groq,ollama` |
| `SENTINEL_LLM_ORCHESTRATOR_PROVIDER` / `_MODEL` / `_BASE_URL` | Orchestrator role selection |
| `SENTINEL_LLM_SPECIALIST_PROVIDER` / `_MODEL` / `_BASE_URL` | Specialist role selection |
| `SENTINEL_LLM_<PROVIDER>_MODEL` / `_BASE_URL` / `_API_KEY` | Per-provider overrides, e.g. `SENTINEL_LLM_CUSTOM_BASE_URL`, `SENTINEL_LLM_OPENAI_API_KEY` (provider name upper-cased) |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY` / `GOOGLE_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `OLLAMA_API_KEY` (optional), `SENTINEL_LLM_CUSTOM_API_KEY` / `CUSTOM_LLM_API_KEY` (optional) | Provider API keys |
| `SENTINEL_LLM_TIMEOUT` | Completion timeout seconds (default 30, range 1–300) |
| `SENTINEL_LLM_HEALTH_TIMEOUT` | Health-check timeout seconds (default 10, range 1–60) |
| `SENTINEL_LLM_MAX_RETRIES` | Retries per attempt chain (default 2, range 0–5; exponential backoff, `Retry-After` honoured) |
| `SENTINEL_LLM_RETRY_BASE_DELAY` | Retry backoff base seconds (default 0.5, range 0–30) |
| `SENTINEL_LLM_MAX_OUTPUT_TOKENS` | Output cap per completion (default 1024, range 1–32768) |
| `SENTINEL_LLM_MAX_REQUESTS` | Budget: provider HTTP attempts, retries included |
| `SENTINEL_LLM_MAX_TOKENS` | Budget: total tokens |
| `SENTINEL_LLM_MAX_COST_USD` | Budget: estimated cost in USD |

Key resolution order per provider: `SENTINEL_LLM_<PROVIDER>_API_KEY`,
then the config file's `api_key_env` target, then the provider's
standard env names above, then an embedded config-file `api_key`.
There is no generic `SENTINEL_LLM_API_KEY` variable.

### Config file

Top-level keys: `provider`, `model`, `base_url`, `fallback` (list of
provider names or `{provider, model, base_url}` objects), `roles`
(`orchestrator` / `specialist`, each a provider section), `providers`
(per-provider sections), `timeout_seconds`,
`health_timeout_seconds`, `max_retries`, `retry_base_delay_seconds`,
`max_output_tokens`, `budgets` (`max_requests`, `max_total_tokens`,
`max_cost_usd`), `pricing` (per-provider/model
`input_per_1m`/`output_per_1m` overrides), `enabled`.

Provider sections (`providers.<name>`, `roles.<role>`, fallback
objects) accept `provider`, `model`, `base_url`, `api_key`,
`api_key_env`, `extra_headers` (auth/content headers are forbidden
there). Prefer `"api_key_env": "MY_KEY"` over embedding `"api_key"`.
A file containing an embedded key must not be group/other-readable on
POSIX (`chmod 600`); SENTINEL refuses it otherwise.

### Separate roles

Orchestrator and specialist agents can use different providers/models
(e.g. a stronger model to plan, a cheaper/faster one for specialists)
via `roles` in the file or the `SENTINEL_LLM_ORCHESTRATOR_*` /
`SENTINEL_LLM_SPECIALIST_*` env vars. A role that sets only a
model/base-url inherits the primary provider. Unset roles use the
primary. Test a role with `sentinel llm test --role orchestrator`.

## Budgets, usage, cost

Token usage is tracked per provider/model (in-memory, per process).
Cost is estimated from a documented price table
(`sentinel/llm/pricing.py`, USD per 1M tokens, with an as-of date).
Models/routes without a known price — custom endpoints, OpenRouter
routes, unlisted models — report `estimated_cost_usd: null`; a price
is never invented. Supply your own via config `pricing` overrides.
Ollama (local) is a known zero provider charge.

Budget checks run **before** each attempt (input estimate + output
cap), so a request that would bust a token/cost budget is not sent.
If a cost budget is set but a model's price is unknown, that provider
is skipped (fail closed); a priced fallback that fits the same budget
may still run.

## Prompt-injection defense

Tool output, finding evidence, and documents are untrusted data.
Anything passed as `untrusted=` to the client — and the whole agent
prompt in the agent adapter — is sanitized (instruction-override,
fake role markers, tool-call payloads, ANSI/zero-width/bidi smuggling
neutralized) and wrapped in `<untrusted_data>` blocks. A fixed system
policy states the advisory-only limits. Even a fully hijacked reply
can only reorder the approved option list; the agents drop anything
else. Tests in `tests/integration/test_v4_llm.py` prove injected
instructions cannot change scope, approval, budget, or tool choice
beyond the approved options.

## Python API

```python
from sentinel.llm import (LLMClient, load_llm_config,
                          make_orchestrator_llm_client,
                          make_specialist_llm_client, rank_options)

client = LLMClient(load_llm_config())
print(client.status())            # masked; usage included
print(client.health())            # connection test
result = client.complete(
    "Summarize these findings",
    untrusted=[("nmap", raw_tool_output)])   # sanitized + tagged

orchestrator_llm = make_orchestrator_llm_client(client=client)  # or None
specialist_llm = make_specialist_llm_client(client=client)      # or None
```

## Limitations

- Usage/budget state is per-process and in-memory (not persisted).
- Cost figures are estimates from the price table, not invoices;
  cached/batch pricing is not modelled.
- Health checks use each provider's list-models endpoint; some
  OpenAI-compatible endpoints do not implement it, in which case
  `model_available` is `null` and health may report an HTTP error
  even though completions would work.
- Completions are non-streaming; one system + one user message.
