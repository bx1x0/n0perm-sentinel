"""Multi-provider LLM integration.

Providers: OpenAI, Anthropic Claude, Google Gemini, Groq, OpenRouter,
Ollama, and custom OpenAI-compatible endpoints.  The LLM is advisory
only -- deterministic policy remains the sole authority for scope,
approval, budgets and tool selection -- and SENTINEL runs fully in
MCP-only / rule-only mode with no key configured.

Quick start::

    from sentinel.llm import load_llm_config, LLMClient
    from sentinel.llm import make_orchestrator_llm_client

    client = LLMClient(load_llm_config())   # env + config file
    print(client.status())                  # masked, never keys
    llm = make_orchestrator_llm_client(client=client)  # or None
    orchestrator = OrchestratorAgent(registry, ctx, llm_client=llm)

CLI: ``sentinel llm list|status|test``.  See ``docs/LLM-CONFIGURATION.md``.
"""
from sentinel.llm.adapter import (make_agent_llm_client,
                                  make_orchestrator_llm_client,
                                  make_specialist_llm_client,
                                  rank_options, reorder_only)
from sentinel.llm.client import (ADVISORY_SYSTEM_PROMPT,
                                 CompletionResult, LLMClient,
                                 UsageTracker, estimate_tokens)
from sentinel.llm.config import LLMConfig, ResolvedProvider, \
    load_llm_config
from sentinel.llm.errors import (LLMBudgetExceeded, LLMConfigError,
                                 LLMError, LLMNotConfigured,
                                 LLMProviderError, redact_secrets)
from sentinel.llm.pricing import PRICING_AS_OF, estimate_cost_usd, \
    pricing_for
from sentinel.llm.providers import PROVIDERS, PROVIDER_ORDER, \
    normalize_provider

__all__ = [
    "ADVISORY_SYSTEM_PROMPT",
    "CompletionResult",
    "LLMBudgetExceeded",
    "LLMClient",
    "LLMConfig",
    "LLMConfigError",
    "LLMError",
    "LLMNotConfigured",
    "LLMProviderError",
    "PRICING_AS_OF",
    "PROVIDERS",
    "PROVIDER_ORDER",
    "ResolvedProvider",
    "UsageTracker",
    "estimate_cost_usd",
    "estimate_tokens",
    "load_llm_config",
    "make_agent_llm_client",
    "make_orchestrator_llm_client",
    "make_specialist_llm_client",
    "normalize_provider",
    "pricing_for",
    "rank_options",
    "redact_secrets",
    "reorder_only",
]
