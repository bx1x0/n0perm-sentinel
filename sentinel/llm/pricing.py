"""Documented LLM price table for cost *estimation*.

Prices are USD per 1,000,000 tokens (input, output), transcribed from
the providers' public pricing pages as of ``PRICING_AS_OF``.  They are
estimates for budgeting/reporting only -- the provider invoice is
authoritative, prices change, and cached/batch/tiered pricing is not
modelled.

Rules:
* Only models listed here (or supplied via config ``pricing``
  overrides) have a known price.
* Anything else -- custom endpoints, OpenRouter routes (price depends
  on the upstream route), unlisted models -- returns ``None``
  (unknown).  A price is never invented.
* Ollama is local inference: no per-token provider charge, so its
  known price is 0.  (Electricity/hardware are out of scope.)
* Dated variants of a listed model (``gpt-4o-mini-2024-07-18``,
  ``claude-3-5-haiku-20241022``) inherit the base model's price via
  longest-prefix match within the same provider.
"""
from __future__ import annotations

__all__ = [
    "PRICING_AS_OF",
    "PRICE_TABLE",
    "pricing_for",
    "estimate_cost_usd",
]

PRICING_AS_OF = "2026-12-20"

# (provider, model) -> (input_usd_per_1m, output_usd_per_1m)
PRICE_TABLE = {
    # OpenAI public pricing.
    ("openai", "gpt-4o-mini"): (0.15, 0.60),
    ("openai", "gpt-4o"): (2.50, 10.00),
    ("openai", "gpt-4.1-mini"): (0.40, 1.60),
    ("openai", "gpt-4.1"): (2.00, 8.00),
    # Anthropic public pricing.
    ("anthropic", "claude-3-5-haiku"): (0.80, 4.00),
    ("anthropic", "claude-3-5-sonnet"): (3.00, 15.00),
    ("anthropic", "claude-sonnet-4"): (3.00, 15.00),
    ("anthropic", "claude-opus-4"): (15.00, 75.00),
    # Google Gemini public pricing (standard tier, <=200k context).
    ("gemini", "gemini-2.0-flash"): (0.10, 0.40),
    ("gemini", "gemini-1.5-flash"): (0.075, 0.30),
    ("gemini", "gemini-1.5-pro"): (1.25, 5.00),
    # Groq public pricing.
    ("groq", "llama-3.3-70b-versatile"): (0.59, 0.79),
    ("groq", "llama-3.1-8b-instant"): (0.05, 0.08),
    # Local inference: known zero provider charge.
    ("ollama", "*"): (0.0, 0.0),
    # Deliberately absent: openrouter (route-dependent), custom
    # (operator-defined endpoint) -> unknown (None) unless overridden.
}


def _override_price(provider, model, overrides):
    if not overrides:
        return None
    # Nested form: {"openai": {"my-model": {"input_per_1m": ..,
    #                                       "output_per_1m": ..}}}
    nested = overrides.get(provider)
    if isinstance(nested, dict) and isinstance(nested.get(model), dict):
        entry = nested[model]
        return (float(entry["input_per_1m"]),
                float(entry["output_per_1m"]))
    # Flat form: {"my-model": {...}} applies to any provider.
    flat = overrides.get(model)
    if isinstance(flat, dict) and "input_per_1m" in flat:
        return (float(flat["input_per_1m"]),
                float(flat["output_per_1m"]))
    return None


def pricing_for(provider, model, overrides=None):
    """``(input_per_1m, output_per_1m)`` or ``None`` when unknown."""
    if not provider or not model:
        return None
    override = _override_price(provider, model, overrides)
    if override is not None:
        return override
    exact = PRICE_TABLE.get((provider, model))
    if exact is not None:
        return exact
    wildcard = PRICE_TABLE.get((provider, "*"))
    if wildcard is not None:
        return wildcard
    # Dated / -latest variants of a listed base model, same provider.
    best = None
    for (prov, base), price in PRICE_TABLE.items():
        if prov != provider or base == "*":
            continue
        if model.startswith(base + "-"):
            if best is None or len(base) > len(best[0]):
                best = (base, price)
    return best[1] if best else None


def estimate_cost_usd(provider, model, input_tokens, output_tokens,
                      overrides=None):
    """Estimated USD cost, or ``None`` when pricing or token counts
    are unknown.  Never guesses."""
    if input_tokens is None or output_tokens is None:
        return None
    price = pricing_for(provider, model, overrides)
    if price is None:
        return None
    return (input_tokens * price[0] + output_tokens * price[1]) / 1_000_000
