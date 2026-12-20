"""Built-in web adapters, extended pack, for N0PERM SENTINEL (stdlib only).

Tools: graphql_introspection_check, api_endpoint_discovery,
jwt_weakness_check (offline), session_cookie_entropy,
clickjacking_check, mixed_content_check, sri_check, csp_evaluator,
hsts_check, exposed_files_check, directory_listing_check,
http_method_tampering_check, rate_limit_probe, websocket_probe,
subdomain_takeover_check, cache_poisoning_probe.

Shared HTTP plumbing is reused from builtin_web (http.client based, so
duplicate headers survive and redirects are explicit). Every network
tool is scope-gated by the registry (network=True, target_param=
"target") and re-checks scope in run_local before touching the
network, matching builtin_network's defense-in-depth. Probes are
benign and bounded: method tampering only touches a random sentinel
path, the rate-limit probe sends at most 20 requests, and exposed-file
evidence never includes secret values.
"""
from __future__ import annotations

import base64
import binascii
import collections
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import math
import re
import socket
import ssl
import urllib.parse
import uuid

from sentinel.adapters.base import BuiltinAdapter, get_bool, get_int, get_str
from sentinel.adapters.builtin_web import (
    _SESSION_COOKIE_HINTS,
    _connect_pinned,
    _effective_timeout,
    _fetch_following,
    _header,
    _header_map,
    _headers_all,
    _http_request,
    _normalize_url,
    _origin,
    _parse_set_cookie,
    _pinned_for_host,
    _unreachable,
    _web_params,
)
from sentinel.core.models import ParamSpec, Severity, ToolSpec

_FETCH_ERRORS = (OSError, http.client.HTTPException)


def _require_scope(ctx, target: str) -> None:
    scope = getattr(ctx, "scope", None)
    require = getattr(scope, "require", None)
    if callable(require):
        require(target)


def _prepare(ctx, params):
    """Normalize + scope-check the target. Returns (url, timeout)."""
    url = _normalize_url(get_str(params, "target"))
    _require_scope(ctx, url)
    return url, _effective_timeout(ctx, params)


def _body_text(resp: dict) -> str:
    return resp["body"].decode("utf-8", "replace")


# --------------------------------------------------------------------------
# graphql_introspection_check
# --------------------------------------------------------------------------

_INTROSPECTION_QUERY = (
    "query SentinelIntrospection { __schema { queryType { name } "
    "mutationType { name } types { name kind } } }"
)


class GraphqlIntrospectionCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="graphql_introspection_check",
        category="web",
        description="POST a GraphQL introspection query to the endpoint and "
                    "flag enabled introspection / exposed GraphiQL IDE, which "
                    "hand attackers the full API schema.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("path", "string", default="",
                      description="GraphQL path (default: target path if "
                                  "non-root, else /graphql)"),
        ]),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        path = get_str(params, "path").strip()
        if path:
            endpoint = _origin(url) + (path if path.startswith("/") else "/" + path)
        elif urllib.parse.urlparse(url).path not in ("", "/"):
            endpoint = url
        else:
            endpoint = _origin(url) + "/graphql"
        payload = json.dumps({"query": _INTROSPECTION_QUERY}).encode()
        try:
            resp = _http_request(
                endpoint, method="POST", timeout=timeout, body=payload,
                headers={"Content-Type": "application/json",
                         "Accept": "application/json"}, ctx=ctx)
        except _FETCH_ERRORS as exc:
            return _unreachable(self, endpoint, exc)
        text = _body_text(resp)
        findings = []
        if re.search(r"graphiql|graphql-playground|apollo.*sandbox", text,
                     re.IGNORECASE) and "text/html" in (
                _header(resp["headers"], "Content-Type") or ""):
            findings.append(self.finding(
                endpoint, "GraphQL IDE exposed", Severity.MEDIUM,
                "An in-browser GraphQL IDE (GraphiQL/Playground) is served "
                "publicly; it should not be reachable in production.",
                evidence=f"POST {endpoint} -> {resp['status']} HTML IDE page"))
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        schema = None
        if isinstance(data, dict):
            schema = (data.get("data") or {}).get("__schema")
        if schema:
            types = [t.get("name") for t in schema.get("types") or []
                     if isinstance(t, dict) and t.get("name")
                     and not str(t["name"]).startswith("__")]
            query_type = (schema.get("queryType") or {}).get("name")
            findings.append(self.finding(
                endpoint, "GraphQL introspection enabled", Severity.HIGH,
                "The endpoint answers introspection queries, disclosing the "
                "full schema (types, fields, mutations) to unauthenticated "
                "callers. Disable introspection in production.",
                evidence=f"queryType={query_type} types({len(types)})="
                         + ", ".join(types[:25])))
            return findings
        errors = ""
        if isinstance(data, dict) and data.get("errors"):
            errors = "; ".join(str(e.get("message", "")) for e in data["errors"]
                               if isinstance(e, dict))[:400]
        if re.search(r"introspection.*(disabled|not allowed|forbidden)",
                     errors, re.IGNORECASE):
            findings.append(self.finding(
                endpoint, "GraphQL introspection disabled", Severity.INFO,
                "The endpoint explicitly refuses introspection queries.",
                evidence=errors))
        elif resp["status"] in (404, 405, 410):
            findings.append(self.finding(
                endpoint, "No GraphQL endpoint found", Severity.INFO,
                f"POST to the GraphQL path returned HTTP {resp['status']}; "
                "no GraphQL service appears to be exposed there (try the "
                "path parameter if it lives elsewhere).",
                evidence=f"status={resp['status']}"))
        elif errors:
            findings.append(self.finding(
                endpoint, "GraphQL endpoint present, introspection refused",
                Severity.INFO,
                "The endpoint speaks GraphQL but returned errors instead of "
                "a schema; introspection does not appear to be enabled.",
                evidence=errors))
        else:
            findings.append(self.finding(
                endpoint, "Introspection not confirmed", Severity.INFO,
                f"POST returned HTTP {resp['status']} without a schema in "
                "the response.",
                evidence=f"status={resp['status']} body_bytes={len(resp['body'])}"))
        return findings


# --------------------------------------------------------------------------
# api_endpoint_discovery
# --------------------------------------------------------------------------

# path -> (severity if openly accessible, label)
_API_PATHS = {
    "/api": (Severity.INFO, "API root"),
    "/api/v1": (Severity.INFO, "API v1 root"),
    "/api/v2": (Severity.INFO, "API v2 root"),
    "/api/v3": (Severity.INFO, "API v3 root"),
    "/v1": (Severity.INFO, "versioned API root"),
    "/v2": (Severity.INFO, "versioned API root"),
    "/rest": (Severity.INFO, "REST API root"),
    "/rest/v1": (Severity.INFO, "REST API v1 root"),
    "/graphql": (Severity.INFO, "GraphQL endpoint"),
    "/api/graphql": (Severity.INFO, "GraphQL endpoint"),
    "/openapi.json": (Severity.LOW, "OpenAPI schema"),
    "/swagger.json": (Severity.LOW, "Swagger schema"),
    "/api/openapi.json": (Severity.LOW, "OpenAPI schema"),
    "/api/docs": (Severity.LOW, "API documentation"),
    "/api-docs": (Severity.LOW, "API documentation"),
    "/swagger-ui.html": (Severity.LOW, "Swagger UI"),
    "/swagger-ui": (Severity.LOW, "Swagger UI"),
    "/redoc": (Severity.LOW, "ReDoc API documentation"),
    "/.well-known/openapi": (Severity.LOW, "OpenAPI discovery document"),
    "/api/health": (Severity.INFO, "health endpoint"),
    "/health": (Severity.INFO, "health endpoint"),
    "/api/status": (Severity.INFO, "status endpoint"),
    "/api/users": (Severity.MEDIUM, "user collection endpoint"),
    "/api/admin": (Severity.MEDIUM, "admin API endpoint"),
}


class ApiEndpointDiscoveryAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="api_endpoint_discovery",
        category="web",
        description="Probe common API roots and schema/documentation paths "
                    "(/api/v1, /openapi.json, /swagger-ui, /graphql...) with "
                    "soft-404 baseline detection; flag openly accessible "
                    "schemas, docs and data collections.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("paths", "string", default="",
                      description="Comma-separated paths to probe instead of "
                                  "the built-in list"),
            ParamSpec("concurrency", "integer", default=8,
                      description="Parallel requests (max 20)"),
        ]),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        origin = _origin(url)
        concurrency = max(1, min(20, get_int(params, "concurrency", 8)))
        custom = get_str(params, "paths").strip()
        if custom:
            paths = [p.strip() if p.strip().startswith("/") else "/" + p.strip()
                     for p in custom.split(",") if p.strip()]
        else:
            paths = list(_API_PATHS)
        try:
            baseline = _http_request(
                f"{origin}/sentinel-nonexistent-{uuid.uuid4().hex[:12]}",
                timeout=timeout, ctx=ctx)
        except _FETCH_ERRORS as exc:
            return _unreachable(self, url, exc)
        soft_404 = baseline["status"] == 200
        baseline_len = len(baseline["body"])
        findings = []
        if soft_404:
            findings.append(self.finding(
                origin, "Soft-404 behaviour detected", Severity.INFO,
                "A non-existent path returns HTTP 200; responses matching "
                "the baseline body size are filtered out.",
                evidence=f"baseline status=200 body_bytes={baseline_len}"))

        def check(path):
            try:
                resp = _http_request(origin + path, timeout=timeout, ctx=ctx)
                return path, resp
            except _FETCH_ERRORS:
                return path, None

        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            results = list(pool.map(check, paths))
        hits = 0
        for path, resp in results:
            if resp is None or resp["status"] == 404:
                continue
            if soft_404 and resp["status"] == 200 and \
                    abs(len(resp["body"]) - baseline_len) <= max(64, baseline_len // 20):
                continue
            severity, label = _API_PATHS.get(path, (Severity.INFO, "API path"))
            ctype = _header(resp["headers"], "Content-Type") or ""
            if resp["status"] == 200:
                hits += 1
                findings.append(self.finding(
                    origin + path, f"Accessible API path: {path} ({label})",
                    severity,
                    f"{path} returns HTTP 200 ({label})"
                    + (" without authentication; schema/documentation "
                       "disclosure maps the API for attackers."
                       if severity.rank >= Severity.LOW.rank else "."),
                    evidence=f"GET {path} -> 200 {ctype} "
                             f"{len(resp['body'])} bytes"))
            elif resp["status"] in (401, 403):
                hits += 1
                findings.append(self.finding(
                    origin + path, f"Protected API path: {path} ({label})",
                    Severity.INFO,
                    f"{path} exists but requires authentication "
                    f"(HTTP {resp['status']}).",
                    evidence=f"GET {path} -> {resp['status']}"))
            elif resp["status"] in (301, 302, 303, 307, 308):
                hits += 1
                findings.append(self.finding(
                    origin + path, f"API path redirects: {path} ({label})",
                    Severity.INFO,
                    f"{path} redirects to "
                    f"{_header(resp['headers'], 'Location')}.",
                    evidence=f"GET {path} -> {resp['status']}"))
        findings.append(self.finding(
            origin, "API discovery summary", Severity.INFO,
            f"Probed {len(paths)} API path(s); {hits} interesting "
            "response(s)."))
        return findings


# --------------------------------------------------------------------------
# jwt_weakness_check (offline)
# --------------------------------------------------------------------------

# Small built-in list of notorious HMAC secrets. This is a weakness
# check against a token the operator supplied, not a cracker: the list
# is deliberately tiny and no wordlist file is read.
_WEAK_JWT_SECRETS = [
    "", "secret", "password", "123456", "12345678", "123456789", "qwerty",
    "letmein", "admin", "changeme", "default", "test", "testing", "dev",
    "development", "jwt", "jwtsecret", "jwt-secret", "secretkey",
    "secret-key", "mysecret", "supersecret", "super-secret", "s3cr3t",
    "key", "private", "public", "token", "auth", "session", "your-secret",
    "your-256-bit-secret", "your_jwt_secret", "shhh", "keyboard cat",
    "correcthorsebatterystaple", "hunter2", "passw0rd", "p@ssw0rd",
    "12345", "1234", "0000", "1111", "abc123", "iloveyou", "monkey",
    "dragon", "football", "sunshine", "master", "shadow", "superman",
    "trustno1", "starwars", "whatever", "freedom", "hello", "world",
    "example", "demo", "sample", "insecure", "weak", "pleasechange",
]

_HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
              "HS512": hashlib.sha512}


def _b64url_decode(segment: str) -> bytes:
    segment = segment.strip()
    segment += "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment.encode())


class JwtWeaknessCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="jwt_weakness_check",
        category="web",
        description="Offline JWT weakness check on a supplied token: "
                    "alg=none, missing/far-future expiry, dangerous header "
                    "params (kid/jku/x5u), and HS* signatures verifiable "
                    "with a small built-in list of notorious weak secrets.",
        kind="builtin",
        network=False,
        target_param="token",
        params=[
            ParamSpec("token", "string", required=True,
                      description="JWT to check (offline; never sent anywhere)"),
            ParamSpec("extra_secrets", "string", default="",
                      description="Comma-separated extra candidate secrets "
                                  "to try in addition to the built-in list"),
        ],
    )

    def run_local(self, ctx, params):
        token = get_str(params, "token").strip()
        label = "supplied JWT"
        parts = token.split(".")
        if len(parts) != 3:
            return [self.finding(
                label, "Malformed JWT", Severity.MEDIUM,
                f"Expected 3 dot-separated segments, found {len(parts)}; "
                "anything accepting this as a JWT is parsing it loosely.")]
        try:
            header = json.loads(_b64url_decode(parts[0]))
            payload = json.loads(_b64url_decode(parts[1]))
        except (ValueError, binascii.Error) as exc:
            return [self.finding(
                label, "Malformed JWT", Severity.MEDIUM,
                "Header/payload segments are not base64url-encoded JSON.",
                evidence=str(exc))]
        if not isinstance(header, dict) or not isinstance(payload, dict):
            return [self.finding(label, "Malformed JWT", Severity.MEDIUM,
                                 "Header and payload must be JSON objects.")]
        alg = str(header.get("alg", "")).strip()
        findings = [self.finding(
            label, f"JWT header alg={alg or '(missing)'}", Severity.INFO,
            "Claims present: " + (", ".join(sorted(payload)) or "(none)"),
            evidence=f"header keys: {', '.join(sorted(header))}")]
        if alg.lower() in ("none", ""):
            sev = Severity.CRITICAL if not parts[2] else Severity.HIGH
            findings.append(self.finding(
                label, "JWT alg=none (unsigned token)", sev,
                "The token declares no signature algorithm"
                + (" and carries no signature; any verifier that honours "
                   "alg=none accepts forged claims from anyone."
                   if not parts[2] else
                   "; verifiers must reject alg=none outright."),
                evidence=f"alg={alg!r} signature_bytes={len(parts[2])}"))
        for param_name in ("jku", "x5u"):
            if param_name in header:
                findings.append(self.finding(
                    label, f"JWT header carries {param_name} URL",
                    Severity.MEDIUM,
                    f"The {param_name} header points verifiers at an "
                    "attacker-controllable key URL; it must be allowlisted "
                    "or ignored.",
                    evidence=f"{param_name}={header[param_name]!r}"[:300]))
        kid = str(header.get("kid", ""))
        if kid and re.search(r"\.\.|/|\x00|union|select|'|\"", kid, re.IGNORECASE):
            findings.append(self.finding(
                label, "Suspicious JWT kid header", Severity.MEDIUM,
                "The kid value contains path/SQL metacharacters; kid is a "
                "classic injection point into key lookup.",
                evidence=f"kid={kid!r}"[:300]))
        now = None
        exp = payload.get("exp")
        if exp is None:
            findings.append(self.finding(
                label, "JWT has no expiry (exp)", Severity.LOW,
                "A token without exp never expires; a leaked token is "
                "usable forever."))
        elif isinstance(exp, (int, float)):
            import time as _time
            now = _time.time()
            if exp < now:
                findings.append(self.finding(
                    label, "JWT is expired", Severity.INFO,
                    "The exp claim is in the past; a correct verifier "
                    "rejects this token.",
                    evidence=f"exp={int(exp)} now={int(now)}"))
            elif exp - now > 366 * 86400:
                findings.append(self.finding(
                    label, "JWT expiry more than a year out", Severity.LOW,
                    "Very long-lived tokens widen the window after theft; "
                    "prefer short access tokens plus refresh rotation.",
                    evidence=f"lifetime_days={int((exp - now) // 86400)}"))
        if alg in _HMAC_ALGS:
            signing_input = f"{parts[0]}.{parts[1]}".encode()
            try:
                signature = _b64url_decode(parts[2]) if parts[2] else b""
            except binascii.Error:
                signature = b""
            candidates = list(_WEAK_JWT_SECRETS)
            extra = get_str(params, "extra_secrets")
            candidates += [s for s in extra.split(",") if s]
            cracked = None
            for secret in candidates:
                digest = hmac.new(secret.encode(), signing_input,
                                  _HMAC_ALGS[alg]).digest()
                if signature and hmac.compare_digest(digest, signature):
                    cracked = secret
                    break
            if cracked is not None:
                findings.append(self.finding(
                    label, "JWT signed with a weak/guessable secret",
                    Severity.CRITICAL,
                    f"The {alg} signature verifies with the notorious "
                    f"secret {cracked!r} from a tiny built-in list, so "
                    "anyone can forge arbitrary claims. Rotate to a long "
                    "random secret (or asymmetric keys) immediately.",
                    evidence=f"alg={alg} secret={cracked!r}"))
            else:
                findings.append(self.finding(
                    label, "JWT secret not in weak list", Severity.INFO,
                    f"The {alg} signature does not verify with any of "
                    f"{len(candidates)} notorious weak secrets. This does "
                    "not prove the secret is strong, only that it is not "
                    "one of the usual suspects."))
        elif alg and alg.lower() != "none":
            findings.append(self.finding(
                label, f"Asymmetric/other alg {alg} not secret-tested",
                Severity.INFO,
                "Only HS256/384/512 can be checked against a secret list; "
                "verify key management for this algorithm separately."))
        return findings


# --------------------------------------------------------------------------
# session_cookie_entropy
# --------------------------------------------------------------------------

def _shannon_bits(value: str) -> float:
    """Estimated entropy of a token value, in bits (Shannon per-char)."""
    if not value:
        return 0.0
    counts = collections.Counter(value)
    n = len(value)
    per_char = -sum((c / n) * math.log2(c / n) for c in counts.values())
    return per_char * n


def _cookie_value_shape(value: str) -> str:
    if re.fullmatch(r"[0-9]+", value):
        return "numeric only"
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value):
        return "UUID"
    if value.count(".") == 2 and all(
            re.fullmatch(r"[A-Za-z0-9_-]+", p) for p in value.split(".")):
        return "JWT-shaped"
    if re.fullmatch(r"[0-9a-fA-F]+", value):
        return "hex"
    if re.fullmatch(r"[A-Za-z0-9+/=_-]+", value):
        return "base64/base64url"
    return "mixed characters"


class SessionCookieEntropyAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="session_cookie_entropy",
        category="web",
        description="Fetch the target and estimate the entropy of session-"
                    "like cookie values (length, charset, Shannon bits, "
                    "numeric/sequential shapes); flag guessable session IDs. "
                    "Cookie values are never echoed in evidence.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("all_cookies", "boolean", default=False,
                      description="Analyse every cookie, not only "
                                  "session-like names"),
        ]),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        try:
            resp, chain = _fetch_following(url, timeout, ctx=ctx)
        except _FETCH_ERRORS as exc:
            return _unreachable(self, url, exc)
        final_url = chain[-1][0]
        raw = _headers_all(resp["headers"], "Set-Cookie")
        if not raw:
            return [self.finding(final_url, "No cookies set", Severity.INFO,
                                 "The response sets no cookies, so there is "
                                 "no session cookie to assess.")]
        cookies = [_parse_set_cookie(c) for c in raw]
        analyse_all = get_bool(params, "all_cookies", False)
        selected = [c for c in cookies if analyse_all or any(
            h in c["name"].lower() for h in _SESSION_COOKIE_HINTS)]
        if not selected:
            return [self.finding(
                final_url, "No session-like cookies set", Severity.INFO,
                "Cookies set: " + ", ".join(c["name"] for c in cookies)
                + ". None look like session cookies (retry with "
                  "all_cookies=true to analyse them anyway).")]
        findings = []
        for cookie in selected:
            name, value = cookie["name"], cookie["value"]
            bits = _shannon_bits(value)
            shape = _cookie_value_shape(value)
            evidence = (f"cookie={name} length={len(value)} shape={shape} "
                        f"estimated_bits={bits:.0f}")
            repeated = len(value) >= 8 and any(
                value == value[:k] * (len(value) // k)
                for k in range(1, len(value) // 2 + 1)
                if len(value) % k == 0)
            if shape == "numeric only" or bits < 64 or repeated:
                findings.append(self.finding(
                    final_url, f"Low-entropy session cookie '{name}'",
                    Severity.MEDIUM,
                    f"The '{name}' value carries only ~{bits:.0f} bits of "
                    f"estimated entropy ({shape}, {len(value)} chars)"
                    + (" and is a repeated pattern" if repeated else "")
                    + ". Session IDs need at least 128 bits from a CSPRNG; "
                      "guessable IDs allow session hijacking by enumeration.",
                    evidence=evidence))
            elif bits < 128:
                findings.append(self.finding(
                    final_url, f"Session cookie '{name}' below 128 bits",
                    Severity.LOW,
                    f"The '{name}' value carries ~{bits:.0f} bits of "
                    "estimated entropy; 128 bits from a CSPRNG is the "
                    "accepted floor for session identifiers.",
                    evidence=evidence))
            else:
                findings.append(self.finding(
                    final_url, f"Session cookie '{name}' entropy looks adequate",
                    Severity.INFO,
                    f"The '{name}' value carries ~{bits:.0f} bits of "
                    f"estimated entropy ({shape}, {len(value)} chars). "
                    "Entropy alone does not prove a CSPRNG was used.",
                    evidence=evidence))
        return findings


# --------------------------------------------------------------------------
# clickjacking_check
# --------------------------------------------------------------------------

def _parse_csp(value: str) -> dict:
    directives: dict[str, list[str]] = {}
    for chunk in value.split(";"):
        tokens = chunk.strip().split()
        if tokens:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives


class ClickjackingCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="clickjacking_check",
        category="web",
        description="Check X-Frame-Options and CSP frame-ancestors; flag "
                    "pages any site can frame (clickjacking / UI redress).",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params(),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        try:
            resp, chain = _fetch_following(url, timeout, ctx=ctx)
        except _FETCH_ERRORS as exc:
            return _unreachable(self, url, exc)
        final_url = chain[-1][0]
        headers = _header_map(resp["headers"])
        xfo = (headers.get("x-frame-options") or "").strip()
        csp = _parse_csp(headers.get("content-security-policy") or "")
        ancestors = csp.get("frame-ancestors")
        evidence = (f"X-Frame-Options={xfo or '(absent)'} "
                    f"frame-ancestors={' '.join(ancestors) if ancestors else '(absent)'}")
        if ancestors is not None:
            if "*" in ancestors:
                return [self.finding(
                    final_url, "CSP frame-ancestors allows any site to frame",
                    Severity.MEDIUM,
                    "frame-ancestors * explicitly permits framing by any "
                    "origin, enabling clickjacking. Restrict it to 'self' "
                    "or named partners.", evidence=evidence)]
            return [self.finding(
                final_url, "Framing restricted by CSP frame-ancestors",
                Severity.INFO,
                "frame-ancestors is present and does not allow arbitrary "
                "origins; clickjacking protection is in place.",
                evidence=evidence)]
        if xfo.upper() in ("DENY", "SAMEORIGIN"):
            return [self.finding(
                final_url, f"Framing restricted by X-Frame-Options: {xfo.upper()}",
                Severity.INFO,
                "X-Frame-Options restricts framing. Adding CSP "
                "frame-ancestors as well covers modern browsers and "
                "partner allowlists.", evidence=evidence)]
        if xfo:
            return [self.finding(
                final_url, "Ineffective X-Frame-Options value",
                Severity.MEDIUM,
                f"X-Frame-Options: {xfo} is not DENY or SAMEORIGIN "
                "(ALLOW-FROM is obsolete and ignored by modern browsers), "
                "so the page can be framed by other sites.",
                evidence=evidence)]
        return [self.finding(
            final_url, "No clickjacking protection", Severity.MEDIUM,
            "Neither X-Frame-Options nor CSP frame-ancestors is set, so "
            "any site can frame this page and redress its UI "
            "(clickjacking). Add frame-ancestors 'self' (and "
            "X-Frame-Options: SAMEORIGIN for legacy browsers).",
            evidence=evidence)]


# --------------------------------------------------------------------------
# mixed_content_check
# --------------------------------------------------------------------------

_ACTIVE_TAGS = {"script", "iframe", "form", "object", "embed", "link"}
_RESOURCE_RE = re.compile(
    r"<(script|img|iframe|link|form|video|audio|source|embed|object|input)\b"
    r"[^>]*?\b(?:src|href|action|poster)\s*=\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE)


class MixedContentCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="mixed_content_check",
        category="web",
        description="Parse the page for http:// subresources (script, "
                    "iframe, form, img, media...). On an HTTPS page these "
                    "are mixed content: active content is blocked/unsafe, "
                    "passive content leaks. Use assume_https to assess an "
                    "HTTP lab page as it would behave under HTTPS.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("assume_https", "boolean", default=False,
                      description="Assess as if the page were served over "
                                  "HTTPS (lab/staging over HTTP)"),
        ]),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        try:
            resp, chain = _fetch_following(url, timeout, ctx=ctx)
        except _FETCH_ERRORS as exc:
            return _unreachable(self, url, exc)
        final_url = chain[-1][0]
        scheme = urllib.parse.urlparse(final_url).scheme
        assume_https = get_bool(params, "assume_https", False)
        text = _body_text(resp)
        active, passive, protocol_relative = [], [], []
        for tag, ref in _RESOURCE_RE.findall(text):
            tag = tag.lower()
            if ref.lower().startswith("http://"):
                (active if tag in _ACTIVE_TAGS else passive).append((tag, ref))
            elif ref.startswith("//"):
                protocol_relative.append((tag, ref))
        findings = []
        if scheme != "https" and not assume_https:
            findings.append(self.finding(
                final_url, "Page served over HTTP", Severity.LOW,
                "Mixed content only applies to HTTPS pages; this page is "
                "plain HTTP, so everything on it is already cleartext. "
                "Re-run over HTTPS (or assume_https=true for a lab) to "
                "assess subresources.",
                evidence=f"scheme={scheme} http_subresources="
                         f"{len(active) + len(passive)}"))
            return findings
        label = " (assessed as HTTPS)" if assume_https and scheme != "https" else ""
        if active:
            findings.append(self.finding(
                final_url, "Active mixed content" + label, Severity.MEDIUM,
                f"{len(active)} active subresource(s) load over http:// on "
                "an HTTPS page. Browsers block most active mixed content, "
                "and anything allowed can be tampered with in transit to "
                "take over the page.",
                evidence="\n".join(f"<{t}> {r}" for t, r in active[:20])))
        if passive:
            findings.append(self.finding(
                final_url, "Passive mixed content" + label, Severity.LOW,
                f"{len(passive)} passive subresource(s) (images/media) load "
                "over http:// on an HTTPS page, leaking browsing activity "
                "and allowing content substitution.",
                evidence="\n".join(f"<{t}> {r}" for t, r in passive[:20])))
        if protocol_relative:
            findings.append(self.finding(
                final_url, "Protocol-relative subresource URLs",
                Severity.INFO,
                f"{len(protocol_relative)} subresource(s) use // URLs, "
                "inheriting the page scheme; explicit https:// is clearer "
                "and safer if the page is ever served over HTTP.",
                evidence="\n".join(f"<{t}> {r}"
                                   for t, r in protocol_relative[:10])))
        if not active and not passive:
            findings.append(self.finding(
                final_url, "No mixed content found" + label, Severity.INFO,
                "No http:// subresources were found in the page markup. "
                "(Resources loaded later by JavaScript are not visible to "
                "this static check.)"))
        return findings


# --------------------------------------------------------------------------
# sri_check
# --------------------------------------------------------------------------

_SRI_TAG_RE = re.compile(
    r"<(script|link)\b([^>]*)>", re.IGNORECASE)
_ATTR_RE = re.compile(r"([\w-]+)\s*=\s*[\"']([^\"']*)[\"']")
_SRI_VALUE_RE = re.compile(
    r"^(sha256|sha384|sha512)-[A-Za-z0-9+/]+={0,2}(\s+(sha256|sha384|sha512)-"
    r"[A-Za-z0-9+/]+={0,2})*$")


class SriCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="sri_check",
        category="web",
        description="Check cross-origin <script> and stylesheet <link> "
                    "tags for Subresource Integrity (integrity=) hashes; a "
                    "compromised CDN otherwise gets script execution on "
                    "your origin.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params(),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        try:
            resp, chain = _fetch_following(url, timeout, ctx=ctx)
        except _FETCH_ERRORS as exc:
            return _unreachable(self, url, exc)
        final_url = chain[-1][0]
        page_host = (urllib.parse.urlparse(final_url).hostname or "").lower()
        text = _body_text(resp)
        external = []
        for tag, attr_text in _SRI_TAG_RE.findall(text):
            attrs = {k.lower(): v for k, v in _ATTR_RE.findall(attr_text)}
            ref = attrs.get("src") if tag.lower() == "script" else attrs.get("href")
            if not ref:
                continue
            if tag.lower() == "link" and "stylesheet" not in \
                    attrs.get("rel", "").lower():
                continue
            absolute = urllib.parse.urljoin(final_url, ref)
            host = (urllib.parse.urlparse(absolute).hostname or "").lower()
            if host and host != page_host:
                external.append((tag.lower(), absolute, attrs))
        if not external:
            return [self.finding(
                final_url, "No cross-origin scripts/stylesheets",
                Severity.INFO,
                "The page loads no cross-origin scripts or stylesheets, "
                "so SRI does not apply.")]
        findings = []
        missing = [(t, u) for t, u, a in external if not a.get("integrity")]
        malformed = [(t, u, a["integrity"]) for t, u, a in external
                     if a.get("integrity")
                     and not _SRI_VALUE_RE.match(a["integrity"].strip())]
        no_cors = [(t, u) for t, u, a in external
                   if a.get("integrity") and "crossorigin" not in a]
        for tag, ref in missing:
            findings.append(self.finding(
                final_url,
                f"Cross-origin {tag} without SRI: "
                f"{urllib.parse.urlparse(ref).hostname}",
                Severity.MEDIUM if tag == "script" else Severity.LOW,
                f"<{tag}> loads {ref} with no integrity hash. If that "
                "host or CDN is compromised, the altered file runs with "
                "your origin's privileges. Add integrity=\"sha384-...\" "
                "and crossorigin=\"anonymous\".",
                evidence=f"<{tag}> {ref}"))
        for tag, ref, integrity in malformed:
            findings.append(self.finding(
                final_url, f"Malformed SRI hash on {tag}", Severity.LOW,
                "The integrity attribute is not a valid "
                "sha256/384/512 base64 hash, so browsers ignore it.",
                evidence=f"{ref} integrity={integrity[:80]!r}"))
        for tag, ref in no_cors:
            findings.append(self.finding(
                final_url, f"SRI without crossorigin on {tag}", Severity.LOW,
                "Integrity checks on cross-origin resources require "
                "crossorigin=\"anonymous\" (CORS mode); without it the "
                "check may not be enforced as intended.",
                evidence=f"<{tag}> {ref}"))
        if not findings:
            findings.append(self.finding(
                final_url, "SRI present on cross-origin resources",
                Severity.INFO,
                f"All {len(external)} cross-origin script(s)/stylesheet(s) "
                "carry a well-formed integrity hash.",
                evidence="\n".join(f"<{t}> {u}" for t, u, _a in external[:20])))
        return findings


# --------------------------------------------------------------------------
# csp_evaluator
# --------------------------------------------------------------------------

class CspEvaluatorAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="csp_evaluator",
        category="web",
        description="Evaluate the Content-Security-Policy header in depth: "
                    "unsafe-inline/unsafe-eval, wildcards, data:/http: "
                    "sources, and missing default-src/object-src/base-uri/"
                    "frame-ancestors. Report-only and <meta> policies are "
                    "called out as weaker.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params(),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        try:
            resp, chain = _fetch_following(url, timeout, ctx=ctx)
        except _FETCH_ERRORS as exc:
            return _unreachable(self, url, exc)
        final_url = chain[-1][0]
        headers = _header_map(resp["headers"])
        csp_value = headers.get("content-security-policy") or ""
        report_only = headers.get("content-security-policy-report-only") or ""
        if not csp_value:
            meta = re.search(
                r"<meta[^>]+http-equiv=[\"']Content-Security-Policy[\"']"
                r"[^>]+content=[\"']([^\"']+)", _body_text(resp),
                re.IGNORECASE)
            if meta:
                csp_value = meta.group(1)
                findings = [self.finding(
                    final_url, "CSP delivered via <meta> only", Severity.LOW,
                    "A meta-delivered CSP cannot use frame-ancestors, "
                    "report-uri or sandbox, and only applies after the tag "
                    "is parsed. Prefer the HTTP header.",
                    evidence=f"meta CSP: {csp_value[:300]}")]
                return findings + self._evaluate(final_url, csp_value)
            if report_only:
                return [self.finding(
                    final_url, "CSP is report-only (not enforced)",
                    Severity.MEDIUM,
                    "Content-Security-Policy-Report-Only only reports "
                    "violations; it blocks nothing. Promote it to an "
                    "enforced policy once reports are clean.",
                    evidence=f"report-only: {report_only[:300]}")]
            return [self.finding(
                final_url, "Missing Content-Security-Policy", Severity.MEDIUM,
                "No CSP header: an XSS flaw can load and run arbitrary "
                "script with no browser-side backstop. Start with "
                "default-src 'self'; object-src 'none'; base-uri 'self'; "
                "frame-ancestors 'self'.")]
        return self._evaluate(final_url, csp_value)

    def _evaluate(self, target: str, csp_value: str) -> list:
        directives = _parse_csp(csp_value)
        findings = []

        def effective(name):
            return directives.get(name, directives.get("default-src"))

        script = effective("script-src") or []
        if "'unsafe-inline'" in script and not any(
                s.startswith("'nonce-") or s.startswith("'sha") for s in script):
            findings.append(self.finding(
                target, "CSP allows 'unsafe-inline' scripts", Severity.MEDIUM,
                "script-src 'unsafe-inline' (without nonces/hashes) lets "
                "injected inline script run, largely defeating CSP as an "
                "XSS defence.", evidence=f"CSP: {csp_value[:400]}"))
        if "'unsafe-eval'" in script:
            findings.append(self.finding(
                target, "CSP allows 'unsafe-eval'", Severity.MEDIUM,
                "script-src 'unsafe-eval' permits eval()/new Function(), "
                "turning many injection sinks into code execution.",
                evidence=f"CSP: {csp_value[:400]}"))
        for name in ("default-src", "script-src", "object-src"):
            sources = directives.get(name) or []
            if "*" in sources:
                findings.append(self.finding(
                    target, f"CSP {name} allows any origin (*)",
                    Severity.MEDIUM,
                    f"{name} * lets content load from anywhere; allowlist "
                    "the specific origins you need.",
                    evidence=f"{name}: {' '.join(sources)}"))
            if "data:" in sources and name in ("script-src", "object-src"):
                findings.append(self.finding(
                    target, f"CSP {name} allows data: URLs", Severity.LOW,
                    f"{name} data: can be abused to inject script/plugin "
                    "content; remove it unless strictly required.",
                    evidence=f"{name}: {' '.join(sources)}"))
            if "http:" in sources:
                findings.append(self.finding(
                    target, f"CSP {name} allows plain http: sources",
                    Severity.LOW,
                    f"{name} http: permits cleartext subresources that a "
                    "network attacker can tamper with; use https:.",
                    evidence=f"{name}: {' '.join(sources)}"))
        if "default-src" not in directives:
            findings.append(self.finding(
                target, "CSP has no default-src", Severity.LOW,
                "Without default-src, every fetch directive you forgot "
                "falls back to allowing everything. Set default-src "
                "'self' (or 'none') as the baseline.",
                evidence=f"directives: {', '.join(sorted(directives))}"))
        object_src = effective("object-src")
        if object_src is None or "'none'" not in object_src:
            findings.append(self.finding(
                target, "CSP object-src is not 'none'", Severity.LOW,
                "Plugins/objects should be disabled with object-src "
                "'none' unless the site genuinely embeds them.",
                evidence=f"object-src: "
                         f"{' '.join(object_src) if object_src else '(unset)'}"))
        if "base-uri" not in directives:
            findings.append(self.finding(
                target, "CSP has no base-uri", Severity.LOW,
                "Without base-uri, injected markup can retarget relative "
                "URLs via a <base> tag. Set base-uri 'self' or 'none'."))
        if "frame-ancestors" not in directives:
            findings.append(self.finding(
                target, "CSP has no frame-ancestors", Severity.LOW,
                "frame-ancestors is the modern clickjacking control; add "
                "frame-ancestors 'self' unless framing is required."))
        if not findings:
            findings.append(self.finding(
                target, "Content-Security-Policy looks strong", Severity.INFO,
                "No unsafe-inline/unsafe-eval, wildcards or cleartext "
                "sources, and the baseline directives are present.",
                evidence=f"CSP: {csp_value[:400]}"))
        else:
            findings.insert(0, self.finding(
                target, "Content-Security-Policy present", Severity.INFO,
                f"{len(directives)} directive(s) set; weaknesses below.",
                evidence=f"CSP: {csp_value[:400]}"))
        return findings


# --------------------------------------------------------------------------
# hsts_check
# --------------------------------------------------------------------------

_PRELOAD_MIN_AGE = 31536000  # one year, hstspreload.org requirement


class HstsCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="hsts_check",
        category="web",
        description="Evaluate Strict-Transport-Security against preload "
                    "criteria (max-age >= 31536000, includeSubDomains, "
                    "preload directive) and flag missing/short/HTTP-served "
                    "policies.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params(),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        try:
            resp, chain = _fetch_following(url, timeout, ctx=ctx)
        except _FETCH_ERRORS as exc:
            return _unreachable(self, url, exc)
        final_url = chain[-1][0]
        scheme = urllib.parse.urlparse(final_url).scheme
        headers = _header_map(resp["headers"])
        hsts = headers.get("strict-transport-security") or ""
        findings = []
        if len(chain) > 1 and urllib.parse.urlparse(chain[0][0]).scheme == "http" \
                and scheme == "https":
            findings.append(self.finding(
                url, "HTTP redirects to HTTPS", Severity.INFO,
                "Plain HTTP requests are redirected to HTTPS; HSTS closes "
                "the remaining first-visit downgrade window."))
        if not hsts:
            sev = Severity.MEDIUM if scheme == "https" else Severity.LOW
            findings.append(self.finding(
                final_url, "Missing Strict-Transport-Security (HSTS)", sev,
                "Without HSTS, a network attacker can downgrade the first "
                "HTTP request (sslstrip) and intercept the session. Send "
                "Strict-Transport-Security: max-age=31536000; "
                "includeSubDomains on HTTPS responses."))
            return findings
        directives = {}
        flags = set()
        for chunk in hsts.split(";"):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "=" in chunk:
                k, v = chunk.split("=", 1)
                directives[k.strip().lower()] = v.strip().strip('"')
            else:
                flags.add(chunk.lower())
        try:
            max_age = int(directives.get("max-age", ""))
        except ValueError:
            max_age = None
        evidence = f"Strict-Transport-Security: {hsts}"
        if scheme != "https":
            findings.append(self.finding(
                final_url, "HSTS served over HTTP (ignored by browsers)",
                Severity.LOW,
                "Browsers ignore Strict-Transport-Security received over "
                "plain HTTP; it must be sent on HTTPS responses. The "
                "criteria below evaluate the header value itself.",
                evidence=evidence))
        if max_age is None:
            findings.append(self.finding(
                final_url, "HSTS max-age missing or invalid", Severity.MEDIUM,
                "An HSTS header without a valid max-age is ignored.",
                evidence=evidence))
        elif max_age == 0:
            findings.append(self.finding(
                final_url, "HSTS disabled (max-age=0)", Severity.MEDIUM,
                "max-age=0 tells browsers to forget the HSTS policy, "
                "reopening downgrade attacks.", evidence=evidence))
        elif max_age < _PRELOAD_MIN_AGE:
            findings.append(self.finding(
                final_url, "HSTS max-age below one year", Severity.LOW,
                f"max-age={max_age} is below the 31536000 (one year) "
                "preload minimum and gives only a short protection "
                "window between visits.", evidence=evidence))
        if "includesubdomains" not in flags:
            findings.append(self.finding(
                final_url, "HSTS missing includeSubDomains", Severity.LOW,
                "Subdomains are not covered, so a downgrade on any "
                "subdomain can still set/steal cookies for the parent. "
                "includeSubDomains is also required for preload.",
                evidence=evidence))
        preload_ready = (max_age is not None and max_age >= _PRELOAD_MIN_AGE
                         and "includesubdomains" in flags
                         and "preload" in flags)
        if "preload" in flags and not preload_ready:
            findings.append(self.finding(
                final_url, "HSTS preload directive but not preload-ready",
                Severity.MEDIUM,
                "The preload directive is present but the preload "
                "criteria are not met (max-age >= 31536000, "
                "includeSubDomains, preload, served over HTTPS with a "
                "valid certificate); hstspreload.org would reject it.",
                evidence=evidence))
        elif preload_ready:
            findings.append(self.finding(
                final_url, "HSTS is preload-ready", Severity.INFO,
                "max-age >= 31536000 with includeSubDomains and preload: "
                "the header meets the preload-list criteria (submission "
                "at hstspreload.org is still a separate step).",
                evidence=evidence))
        elif not findings or all(f.severity == Severity.INFO for f in findings):
            findings.append(self.finding(
                final_url, "HSTS present", Severity.INFO,
                "Strict-Transport-Security is set"
                + ("; add the preload directive once every subdomain is "
                   "HTTPS-ready if you want preload-list inclusion."
                   if "preload" not in flags else "."),
                evidence=evidence))
        return findings


# --------------------------------------------------------------------------
# exposed_files_check
# --------------------------------------------------------------------------

# path -> (severity, label, content signature regex or None)
# Signatures confirm the real file (vs a soft-404 page). Evidence only
# ever carries the label + byte count, never file contents/secrets.
_EXPOSED_FILES = {
    "/.git/HEAD": (Severity.CRITICAL, "exposed .git repository",
                   r"ref:\s*refs/"),
    "/.git/config": (Severity.CRITICAL, "exposed .git config",
                     r"\[core\]|\[remote "),
    "/.env": (Severity.CRITICAL, "environment file with secrets",
              r"(?m)^[A-Z][A-Z0-9_]{2,}="),
    "/.env.bak": (Severity.CRITICAL, "environment file backup",
                  r"(?m)^[A-Z][A-Z0-9_]{2,}="),
    "/.env.example": (Severity.LOW, "example environment file",
                      r"(?m)^[A-Z][A-Z0-9_]{2,}="),
    "/.aws/credentials": (Severity.CRITICAL, "AWS credentials file",
                          r"aws_access_key_id"),
    "/.ssh/id_rsa": (Severity.CRITICAL, "SSH private key",
                     r"PRIVATE KEY"),
    "/id_rsa": (Severity.CRITICAL, "SSH private key", r"PRIVATE KEY"),
    "/.npmrc": (Severity.HIGH, "npm config (may hold auth tokens)",
                r"_authToken|registry="),
    "/backup.zip": (Severity.HIGH, "backup archive", r"^PK\x03\x04"),
    "/backup.tar.gz": (Severity.HIGH, "backup archive", None),
    "/backup.sql": (Severity.HIGH, "database dump",
                    r"CREATE TABLE|INSERT INTO|mysqldump"),
    "/db.sql": (Severity.HIGH, "database dump",
                r"CREATE TABLE|INSERT INTO|mysqldump"),
    "/database.sql": (Severity.HIGH, "database dump",
                      r"CREATE TABLE|INSERT INTO|mysqldump"),
    "/wp-config.php.bak": (Severity.HIGH, "WordPress config backup",
                           r"DB_PASSWORD|DB_NAME"),
    "/config.php.bak": (Severity.HIGH, "configuration file backup",
                        r"<\?php"),
    "/.svn/entries": (Severity.HIGH, "exposed .svn metadata", r"svn|dir"),
    "/.hg/hgrc": (Severity.MEDIUM, "exposed .hg metadata", r"\[paths\]"),
    "/phpinfo.php": (Severity.MEDIUM, "phpinfo() disclosure",
                     r"phpinfo\(\)|PHP Version"),
    "/.DS_Store": (Severity.LOW, "macOS .DS_Store metadata", r"Bud1"),
    "/composer.lock": (Severity.LOW, "Composer lockfile (dependency versions)",
                       r'"packages"'),
    "/package-lock.json": (Severity.LOW, "npm lockfile (dependency versions)",
                           r'"lockfileVersion"'),
    "/.well-known/security.txt": (Severity.INFO, "security.txt", r"Contact:"),
}


class ExposedFilesCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="exposed_files_check",
        category="web",
        description="Probe for publicly exposed sensitive files (.git, "
                    ".env, backups, DB dumps, private keys, cloud "
                    "credentials) and confirm hits by content signature "
                    "with soft-404 filtering. Secret values are never "
                    "copied into findings.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("paths", "string", default="",
                      description="Comma-separated paths to probe instead of "
                                  "the built-in list"),
            ParamSpec("concurrency", "integer", default=8,
                      description="Parallel requests (max 20)"),
        ]),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        origin = _origin(url)
        concurrency = max(1, min(20, get_int(params, "concurrency", 8)))
        custom = get_str(params, "paths").strip()
        if custom:
            paths = [p.strip() if p.strip().startswith("/") else "/" + p.strip()
                     for p in custom.split(",") if p.strip()]
        else:
            paths = list(_EXPOSED_FILES)
        try:
            baseline = _http_request(
                f"{origin}/sentinel-nonexistent-{uuid.uuid4().hex[:12]}",
                timeout=timeout, ctx=ctx)
        except _FETCH_ERRORS as exc:
            return _unreachable(self, url, exc)
        soft_404 = baseline["status"] == 200
        baseline_len = len(baseline["body"])
        findings = []

        def check(path):
            try:
                return path, _http_request(origin + path, timeout=timeout, ctx=ctx)
            except _FETCH_ERRORS:
                return path, None

        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            results = list(pool.map(check, paths))
        hits = 0
        for path, resp in results:
            if resp is None or resp["status"] == 404:
                continue
            severity, label, signature = _EXPOSED_FILES.get(
                path, (Severity.LOW, "accessible file", None))
            if resp["status"] in (401, 403):
                hits += 1
                findings.append(self.finding(
                    origin + path, f"Exists but protected: {path} ({label})",
                    Severity.INFO,
                    f"{path} exists but returns HTTP {resp['status']}; "
                    "confirm the protection cannot be bypassed.",
                    evidence=f"GET {path} -> {resp['status']}"))
                continue
            if resp["status"] != 200:
                continue
            if soft_404 and abs(len(resp["body"]) - baseline_len) <= \
                    max(64, baseline_len // 20):
                continue  # same page as the baseline: not a real hit
            text = resp["body"].decode("utf-8", "replace")
            confirmed = signature is None or re.search(
                signature, text, re.IGNORECASE) is not None
            hits += 1
            if confirmed:
                findings.append(self.finding(
                    origin + path, f"Exposed file: {path} ({label})",
                    severity,
                    f"{path} is publicly downloadable and its contents "
                    f"match a {label}. Remove it from the web root and "
                    "rotate any secrets it contained.",
                    evidence=f"GET {path} -> 200, {len(resp['body'])} bytes, "
                             "content signature matched (contents withheld)"))
            else:
                findings.append(self.finding(
                    origin + path, f"Possible exposed file: {path} ({label})",
                    Severity.LOW,
                    f"{path} returns HTTP 200 but the contents do not match "
                    f"a {label} signature; it may be a catch-all page. "
                    "Verify manually.",
                    evidence=f"GET {path} -> 200, {len(resp['body'])} bytes, "
                             "signature not matched"))
        findings.append(self.finding(
            origin, "Exposed files summary", Severity.INFO,
            f"Probed {len(paths)} sensitive path(s); {hits} interesting "
            "response(s)"
            + (" (soft-404 baseline filtering applied)." if soft_404 else ".")))
        return findings


# --------------------------------------------------------------------------
# directory_listing_check
# --------------------------------------------------------------------------

_LISTING_SIGNATURES = [
    (r"<title>Index of /", "Apache-style autoindex"),
    (r"<h1>Index of /", "Apache-style autoindex"),
    (r"Directory listing for /", "Python http.server listing"),
    (r"<title>Directory listing", "directory listing page"),
    (r"Index of /.*Parent Directory", "autoindex with parent link"),
    (r"<a href=\"\?C=N;O=D\">Name</a>", "Apache mod_autoindex"),
    (r"nginx.*<a href=\"\.\./\">\.\./</a>", "nginx autoindex"),
]
_DEFAULT_LISTING_PATHS = ["/", "/uploads/", "/files/", "/backup/",
                          "/backups/", "/static/", "/images/", "/docs/",
                          "/data/", "/private/"]


class DirectoryListingCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="directory_listing_check",
        category="web",
        description="Fetch common directory paths and detect autoindex "
                    "directory listings, which disclose file names and "
                    "often backups/source that were never linked.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("paths", "string", default="",
                      description="Comma-separated directory paths "
                                  "(default: /, /uploads/, /files/, ...)"),
        ]),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        origin = _origin(url)
        custom = get_str(params, "paths").strip()
        if custom:
            paths = [p.strip() if p.strip().startswith("/") else "/" + p.strip()
                     for p in custom.split(",") if p.strip()]
        else:
            paths = list(_DEFAULT_LISTING_PATHS)
        findings = []
        checked = 0
        for path in paths[:25]:
            try:
                resp = _http_request(origin + path, timeout=timeout, ctx=ctx)
            except _FETCH_ERRORS as exc:
                if checked == 0:
                    return _unreachable(self, url, exc)
                continue
            checked += 1
            if resp["status"] != 200:
                continue
            text = _body_text(resp)
            for pattern, label in _LISTING_SIGNATURES:
                if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
                    sev = Severity.HIGH if "backup" in path or \
                        "private" in path else Severity.MEDIUM
                    entries = len(re.findall(r"<a href=", text,
                                             re.IGNORECASE))
                    findings.append(self.finding(
                        origin + path,
                        f"Directory listing enabled at {path}", sev,
                        f"{path} returns a {label} listing "
                        f"(~{entries} link(s)), disclosing file names to "
                        "anyone. Disable autoindex or add an index page / "
                        "access control.",
                        evidence=f"GET {path} -> 200, signature: {label}"))
                    break
        if not findings:
            findings.append(self.finding(
                origin, "No directory listings found", Severity.INFO,
                f"Checked {checked} directory path(s); none returned an "
                "autoindex listing."))
        return findings


# --------------------------------------------------------------------------
# http_method_tampering_check
# --------------------------------------------------------------------------

class HttpMethodTamperingCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="http_method_tampering_check",
        category="web",
        description="Probe verb tampering safely: PUT/DELETE/PATCH and "
                    "X-HTTP-Method-Override are sent only to a random "
                    "sentinel path that cannot hold real data, so a 2xx "
                    "means the server honours write methods / overrides "
                    "without the expected 405/501 rejection.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("probe_path", "string", default="",
                      description="Sentinel path prefix (default: random "
                                  "/sentinel-method-probe-<id>)"),
        ]),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        origin = _origin(url)
        probe = get_str(params, "probe_path").strip() or \
            f"/sentinel-method-probe-{uuid.uuid4().hex[:12]}"
        if not probe.startswith("/"):
            probe = "/" + probe
        target = origin + probe
        findings = []
        try:
            baseline = _http_request(target, method="GET", timeout=timeout, ctx=ctx)
        except _FETCH_ERRORS as exc:
            return _unreachable(self, url, exc)
        findings.append(self.finding(
            target, "Method tampering probe baseline", Severity.INFO,
            f"GET on the sentinel path returned HTTP {baseline['status']} "
            "(404 expected; the path holds no real resource).",
            evidence=f"GET {probe} -> {baseline['status']}"))
        for method in ("PUT", "DELETE", "PATCH"):
            try:
                resp = _http_request(
                    target, method=method, timeout=timeout,
                    body=b"" if method != "DELETE" else None,
                    headers={"Content-Length": "0"}, ctx=ctx)
            except _FETCH_ERRORS as exc:
                findings.append(self.finding(
                    target, f"{method} probe failed", Severity.INFO,
                    evidence=f"{type(exc).__name__}: {exc}"))
                continue
            if resp["status"] in (200, 201, 202, 204):
                findings.append(self.finding(
                    target, f"Write method accepted: {method}",
                    Severity.MEDIUM,
                    f"{method} on a non-existent sentinel path returned "
                    f"HTTP {resp['status']} instead of 401/403/405. The "
                    "server honours write verbs; verify they require "
                    "authentication and authorisation on real resources "
                    "(verb tampering can bypass rules that only guard "
                    "specific methods).",
                    evidence=f"{method} {probe} -> {resp['status']}"))
            elif resp["status"] in (401, 403):
                findings.append(self.finding(
                    target, f"{method} requires authentication",
                    Severity.INFO,
                    f"{method} returned HTTP {resp['status']}; write "
                    "methods are gated.",
                    evidence=f"{method} {probe} -> {resp['status']}"))
            else:
                findings.append(self.finding(
                    target, f"{method} rejected", Severity.INFO,
                    f"{method} returned HTTP {resp['status']}; the method "
                    "is not honoured on this path.",
                    evidence=f"{method} {probe} -> {resp['status']}"))
        for header_name in ("X-HTTP-Method-Override", "X-HTTP-Method",
                            "X-Method-Override"):
            try:
                resp = _http_request(
                    target, method="POST", timeout=timeout, body=b"",
                    headers={header_name: "DELETE", "Content-Length": "0"}, ctx=ctx)
            except _FETCH_ERRORS:
                continue
            if resp["status"] in (200, 201, 202, 204) and \
                    baseline["status"] not in (200, 201, 202, 204):
                findings.append(self.finding(
                    target,
                    f"Method override honoured: {header_name}",
                    Severity.MEDIUM,
                    f"POST with {header_name}: DELETE returned HTTP "
                    f"{resp['status']} on the sentinel path. If access "
                    "rules distinguish methods, override headers can "
                    "smuggle a DELETE past a POST-only rule; disable "
                    "override handling or apply rules after rewriting.",
                    evidence=f"POST {probe} {header_name}: DELETE -> "
                             f"{resp['status']}"))
                break
        else:
            findings.append(self.finding(
                target, "Method override headers not honoured",
                Severity.INFO,
                "POST with X-HTTP-Method-Override/-Method/-Override: "
                "DELETE did not produce a success response on the "
                "sentinel path."))
        return findings


# --------------------------------------------------------------------------
# rate_limit_probe
# --------------------------------------------------------------------------

_MAX_RATE_PROBE_REQUESTS = 20


class RateLimitProbeAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="rate_limit_probe",
        category="web",
        description="Send a bounded burst (hard cap 20 requests, stops at "
                    "the first 429) and report whether rate limiting "
                    "engages, including Retry-After / RateLimit headers. "
                    "Absence within 20 requests is reported as 'not "
                    "observed', not proof there is none.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("requests", "integer", default=10,
                      description="Requests to send (1-20, hard-capped)"),
        ]),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        count = max(1, min(_MAX_RATE_PROBE_REQUESTS,
                           get_int(params, "requests", 10)))
        statuses: list[int] = []
        rate_headers: dict[str, str] = {}
        retry_after = None
        limited_at = None
        for i in range(count):
            try:
                resp = _http_request(url, timeout=timeout, ctx=ctx)
            except _FETCH_ERRORS as exc:
                if not statuses:
                    return _unreachable(self, url, exc)
                break
            statuses.append(resp["status"])
            headers = _header_map(resp["headers"])
            for name in ("retry-after", "x-ratelimit-limit",
                         "x-ratelimit-remaining", "x-ratelimit-reset",
                         "ratelimit-limit", "ratelimit-remaining",
                         "ratelimit-reset"):
                if name in headers:
                    rate_headers[name] = headers[name]
            if resp["status"] == 429:
                limited_at = i + 1
                retry_after = headers.get("retry-after")
                break
        evidence = (f"requests_sent={len(statuses)} "
                    f"statuses={statuses} "
                    f"rate_headers={rate_headers or '{}'}")
        if limited_at is not None:
            findings = [self.finding(
                url, "Rate limiting active (HTTP 429)", Severity.INFO,
                f"The target returned 429 after {limited_at} rapid "
                "request(s); throttling is in place.",
                evidence=evidence)]
            if not retry_after:
                findings.append(self.finding(
                    url, "429 without Retry-After", Severity.LOW,
                    "Rate-limited responses should carry Retry-After so "
                    "well-behaved clients back off instead of retrying "
                    "blindly.", evidence=evidence))
            return findings
        findings = []
        if rate_headers:
            findings.append(self.finding(
                url, "Rate limit headers advertised", Severity.INFO,
                "RateLimit headers are present but the limit did not "
                f"engage within {len(statuses)} request(s): "
                + ", ".join(f"{k}={v}" for k, v in sorted(rate_headers.items())),
                evidence=evidence))
        findings.append(self.finding(
            url, "No rate limiting observed", Severity.LOW,
            f"{len(statuses)} rapid request(s) all completed without a "
            "429. The limit may simply be higher than this bounded probe; "
            "confirm login/API endpoints throttle credential stuffing and "
            "scraping before relying on it.",
            evidence=evidence))
        return findings


# --------------------------------------------------------------------------
# websocket_probe
# --------------------------------------------------------------------------

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _websocket_handshake(host: str, port: int, path: str, use_tls: bool,
                         timeout: float, origin_header: str | None,
                         ctx=None):
    """One RFC 6455 opening handshake. Returns (status, headers dict).

    The destination is scope/DNS-validated and pinned to a validated
    IP (Host header keeps the original hostname); wss:// enforces TLS
    certificate + hostname verification like ordinary HTTPS.
    """
    pinned = _pinned_for_host(host, ctx=ctx)
    key = base64.b64encode(uuid.uuid4().bytes + uuid.uuid4().bytes[:8]).decode()
    host_header = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host_header}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
        "User-Agent: N0PERM-Sentinel/1.0",
    ]
    if origin_header:
        lines.append(f"Origin: {origin_header}")
    request = ("\r\n".join(lines) + "\r\n\r\n").encode()
    sock = _connect_pinned(pinned, port, timeout, use_tls=use_tls,
                           server_hostname=host)
    try:
        sock.settimeout(timeout)
        sock.sendall(request)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    finally:
        sock.close()
    head = data.decode("iso-8859-1", "replace")
    status_match = re.match(r"HTTP/\d\.\d\s+(\d{3})", head)
    status = int(status_match.group(1)) if status_match else None
    headers = {}
    for line in head.split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    expected_accept = base64.b64encode(
        hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()
    return status, headers, expected_accept


class WebsocketProbeAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="websocket_probe",
        category="web",
        description="Attempt an RFC 6455 WebSocket upgrade handshake; on "
                    "success verify Sec-WebSocket-Accept and re-probe with "
                    "a foreign Origin to detect missing Origin validation "
                    "(cross-site WebSocket hijacking risk).",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("path", "string", default="",
                      description="WebSocket path (default: target path)"),
            ParamSpec("check_origin", "boolean", default=True,
                      description="Re-probe with a foreign Origin header"),
        ]),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname
        use_tls = parsed.scheme == "https"
        port = parsed.port or (443 if use_tls else 80)
        path = get_str(params, "path").strip() or parsed.path or "/"
        if not path.startswith("/"):
            path = "/" + path
        label = f"{'wss' if use_tls else 'ws'}://{host}:{port}{path}"
        try:
            status, headers, expected = _websocket_handshake(
                host, port, path, use_tls, timeout, None, ctx=ctx)
        except (OSError, ssl.SSLError) as exc:
            return _unreachable(self, label, exc)
        if status != 101:
            note = ("426 Upgrade Required suggests an upgrade-capable "
                    "endpoint at a different path/protocol."
                    if status == 426 else
                    "The endpoint did not accept a WebSocket upgrade.")
            return [self.finding(
                label, "No WebSocket upgrade accepted", Severity.INFO,
                note, evidence=f"handshake status={status}")]
        findings = []
        accept = headers.get("sec-websocket-accept", "")
        if accept == expected:
            findings.append(self.finding(
                label, "WebSocket endpoint confirmed", Severity.INFO,
                "The server completed a valid RFC 6455 handshake "
                "(Sec-WebSocket-Accept verified)."
                + (" Plain ws:// is unencrypted; prefer wss://."
                   if not use_tls else ""),
                evidence=f"101 Switching Protocols, "
                         f"Sec-WebSocket-Accept verified"))
        else:
            findings.append(self.finding(
                label, "101 response with invalid Sec-WebSocket-Accept",
                Severity.LOW,
                "The server returned 101 but the accept key does not match "
                "the handshake key; it may be a non-conforming upgrade "
                "handler or a proxy artefact.",
                evidence=f"accept={accept!r}"))
        if get_bool(params, "check_origin", True):
            try:
                status2, _h2, _e2 = _websocket_handshake(
                    host, port, path, use_tls, timeout,
                    "https://sentinel-foreign-origin.example", ctx=ctx)
            except (OSError, ssl.SSLError):
                status2 = None
            if status2 == 101:
                findings.append(self.finding(
                    label, "WebSocket accepts foreign Origin",
                    Severity.MEDIUM,
                    "A handshake with Origin: "
                    "https://sentinel-foreign-origin.example was also "
                    "accepted. If authentication rides on cookies, any "
                    "website can open this socket in a victim's browser "
                    "(cross-site WebSocket hijacking). Validate Origin "
                    "against an allowlist.",
                    evidence="foreign-Origin handshake -> 101"))
            elif status2 is not None:
                findings.append(self.finding(
                    label, "WebSocket rejects foreign Origin",
                    Severity.INFO,
                    f"Foreign-Origin handshake returned HTTP {status2}; "
                    "Origin validation appears to be in place.",
                    evidence=f"foreign-Origin handshake -> {status2}"))
        return findings


# --------------------------------------------------------------------------
# subdomain_takeover_check
# --------------------------------------------------------------------------

# (service, body fingerprint regex, CNAME suffixes)
_TAKEOVER_FINGERPRINTS = [
    ("GitHub Pages", r"There isn't a GitHub Pages site here", ("github.io",)),
    ("Heroku", r"No such app|herokucdn\.com/error-pages/no-such-app",
     ("herokuapp.com", "herokudns.com")),
    ("AWS S3", r"NoSuchBucket|The specified bucket does not exist",
     ("s3.amazonaws.com", "s3-website")),
    ("Microsoft Azure", r"404 Web Site not found|azurewebsites",
     ("azurewebsites.net", "cloudapp.azure.com", "trafficmanager.net")),
    ("Shopify", r"Sorry, this shop is currently unavailable",
     ("myshopify.com",)),
    ("Fastly", r"Fastly error: unknown domain", ("fastly.net",)),
    ("Pantheon", r"The gods are wise|404 error unknown site",
     ("pantheonsite.io",)),
    ("Tumblr", r"Whatever you were looking for doesn't currently exist",
     ("tumblr.com",)),
    ("WordPress.com", r"Do you want to register .*\.wordpress\.com",
     ("wordpress.com",)),
    ("Bitbucket", r"Repository not found", ("bitbucket.io",)),
    ("Ghost", r"The thing you were looking for is no longer here",
     ("ghost.io",)),
    ("Surge", r"project not found", ("surge.sh",)),
    ("Netlify", r"Not Found - Request ID", ("netlify.app", "netlify.com")),
    ("Zendesk", r"Help Center Closed", ("zendesk.com",)),
    ("Unbounce", r"The requested URL was not found on this server",
     ("unbouncepages.com",)),
]


class SubdomainTakeoverCheckAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="subdomain_takeover_check",
        category="web",
        description="Fetch the target and match the body against dangling-"
                    "service fingerprints (GitHub Pages, Heroku, S3, Azure, "
                    "Shopify...), combined with an operator-supplied CNAME "
                    "target. Fingerprint + matching CNAME = likely "
                    "takeover; this tool never claims the resource.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params([
            ParamSpec("cname", "string", default="",
                      description="CNAME target of the hostname, if known "
                                  "(e.g. from dns_records)"),
        ]),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        cname = get_str(params, "cname").strip().lower().rstrip(".")
        cname_service = None
        for service, _pattern, suffixes in _TAKEOVER_FINGERPRINTS:
            if cname and any(cname == s or cname.endswith("." + s)
                             or s in cname for s in suffixes):
                cname_service = service
                break
        try:
            resp = _http_request(url, timeout=timeout, ctx=ctx)
            text = _body_text(resp)
            status = resp["status"]
        except _FETCH_ERRORS as exc:
            if cname_service:
                return [self.finding(
                    url, f"Possible dangling CNAME to {cname_service}",
                    Severity.MEDIUM,
                    f"The hostname does not answer HTTP and its CNAME "
                    f"points at {cname} ({cname_service}). If that "
                    "resource was deleted, anyone can re-register it and "
                    "serve content on your subdomain. Remove the DNS "
                    "record or reclaim the resource.",
                    evidence=f"cname={cname} error={type(exc).__name__}: {exc}")]
            return _unreachable(self, url, exc)
        for service, pattern, suffixes in _TAKEOVER_FINGERPRINTS:
            if re.search(pattern, text, re.IGNORECASE):
                cname_matches = cname_service == service
                sev = Severity.HIGH if cname_matches else Severity.MEDIUM
                findings = [self.finding(
                    url,
                    f"Dangling {service} fingerprint"
                    + (" with matching CNAME (likely takeover)"
                       if cname_matches else ""),
                    sev,
                    f"The response body matches the {service} "
                    "'resource not found' fingerprint"
                    + (f" and the CNAME points at {cname}, so the "
                       "underlying resource appears unclaimed: an attacker "
                       "can register it and serve arbitrary content on "
                       "this hostname (cookies, trust, phishing). Remove "
                       "the DNS record or reclaim the resource now."
                       if cname_matches else
                       ". If the DNS record points at a deleted "
                       f"{service} resource, it can be re-registered by "
                       "anyone; pass the cname parameter to confirm."),
                    evidence=f"status={status} fingerprint={service} "
                             f"cname={cname or '(not supplied)'}")]
                return findings
        if cname_service:
            return [self.finding(
                url, f"CNAME points at {cname_service}, content looks live",
                Severity.LOW,
                f"The CNAME targets {cname} ({cname_service}) but the "
                "response does not match a dangling-resource fingerprint. "
                "Keep the resource claimed; if it is ever deleted, remove "
                "the DNS record in the same change.",
                evidence=f"status={status} cname={cname}")]
        return [self.finding(
            url, "No subdomain takeover fingerprint", Severity.INFO,
            "The response matches no known dangling-service fingerprint"
            + (f" and CNAME {cname} is not a known takeover-prone service."
               if cname else
               " (supply the cname parameter for a stronger verdict)."),
            evidence=f"status={status} cname={cname or '(not supplied)'}" )]


# --------------------------------------------------------------------------
# cache_poisoning_probe
# --------------------------------------------------------------------------

_CACHE_MARKER_HOST = "sentinel-cache-probe.example"


class CachePoisoningProbeAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="cache_poisoning_probe",
        category="web",
        description="Benign web-cache-poisoning probe: send unkeyed-header "
                    "candidates (X-Forwarded-Host/-Proto/-For, X-Host, "
                    "X-Original-URL) with a marker value and check whether "
                    "the marker is reflected into the body/redirect while "
                    "the response is publicly cacheable. Reflection + "
                    "cacheable = poisonable; nothing is stored by us.",
        kind="builtin",
        network=True,
        target_param="target",
        params=_web_params(),
    )

    def run_local(self, ctx, params):
        url, timeout = _prepare(ctx, params)
        try:
            baseline = _http_request(url, timeout=timeout, ctx=ctx)
        except _FETCH_ERRORS as exc:
            return _unreachable(self, url, exc)
        probe_headers = {
            "X-Forwarded-Host": _CACHE_MARKER_HOST,
            "X-Host": _CACHE_MARKER_HOST,
            "X-Forwarded-Proto": "https",
            "X-Forwarded-For": "203.0.113.7",
        }
        try:
            resp = _http_request(url, timeout=timeout, headers=probe_headers, ctx=ctx)
        except _FETCH_ERRORS as exc:
            return [self.finding(url, "Cache probe request failed",
                                 Severity.INFO,
                                 evidence=f"{type(exc).__name__}: {exc}")]
        text = _body_text(resp)
        location = _header(resp["headers"], "Location") or ""
        reflected_in = []
        if _CACHE_MARKER_HOST in text and \
                _CACHE_MARKER_HOST not in _body_text(baseline):
            reflected_in.append("body")
        if _CACHE_MARKER_HOST in location:
            reflected_in.append("Location header")
        headers = _header_map(resp["headers"])
        cache_control = (headers.get("cache-control") or "").lower()
        cacheable = ("public" in cache_control or "s-maxage" in cache_control
                     or bool(re.search(r"max-age=[1-9]", cache_control)))
        cache_evidence = (
            f"Cache-Control={cache_control or '(absent)'} "
            f"Age={headers.get('age', '(absent)')} "
            f"X-Cache={headers.get('x-cache', '(absent)')} "
            f"status={resp['status']}")
        if reflected_in and cacheable:
            return [self.finding(
                url, "Reflected unkeyed header on cacheable response "
                     "(cache poisoning risk)", Severity.HIGH,
                "X-Forwarded-Host/X-Host marker was reflected into the "
                + " and ".join(reflected_in)
                + " and the response is publicly cacheable. If a shared "
                  "cache keys only on the URL, an attacker can poison the "
                  "cached page with their host (links/redirects) for "
                  "every subsequent visitor. Ignore forwarded-host "
                  "headers from untrusted clients or include them in the "
                  "cache key (Vary).",
                evidence=f"reflected_in={','.join(reflected_in)} "
                         f"{cache_evidence}")]
        if reflected_in:
            return [self.finding(
                url, "Reflected unkeyed header (not obviously cacheable)",
                Severity.LOW,
                "The forwarded-host marker was reflected into the "
                + " and ".join(reflected_in)
                + ", but the response does not advertise public caching. "
                  "Still avoid trusting X-Forwarded-Host from untrusted "
                  "clients when building URLs.",
                evidence=f"reflected_in={','.join(reflected_in)} "
                         f"{cache_evidence}")]
        return [self.finding(
            url, "No unkeyed-header reflection", Severity.INFO,
            "The forwarded-host marker was not reflected into the body or "
            "redirect, so this response does not look poisonable via "
            "X-Forwarded-Host/X-Host.",
            evidence=cache_evidence)]


WEB_HARDENING_ADAPTER_CLASSES = [
    GraphqlIntrospectionCheckAdapter,
    ApiEndpointDiscoveryAdapter,
    JwtWeaknessCheckAdapter,
    SessionCookieEntropyAdapter,
    ClickjackingCheckAdapter,
    MixedContentCheckAdapter,
    SriCheckAdapter,
    CspEvaluatorAdapter,
    HstsCheckAdapter,
    ExposedFilesCheckAdapter,
    DirectoryListingCheckAdapter,
    HttpMethodTamperingCheckAdapter,
    RateLimitProbeAdapter,
    WebsocketProbeAdapter,
    SubdomainTakeoverCheckAdapter,
    CachePoisoningProbeAdapter,
]
