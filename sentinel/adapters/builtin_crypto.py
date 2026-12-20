"""Built-in crypto / offline analysis adapters for N0PERM SENTINEL.

Tools (all offline, no network): jwt_analyzer, hash_identifier,
password_strength, ip_intel_offline, email_header_analyzer.

Deliberately no hash cracking and no JWT secret brute-forcing: the JWT
tool only verifies a secret the operator supplies. Passwords are never
echoed back in findings/evidence.
"""
from __future__ import annotations

import base64
import datetime
import email
import email.policy
import hashlib
import hmac
import ipaddress
import json
import math
import re

from sentinel.adapters.base import BuiltinAdapter, get_str
from sentinel.core.models import ParamSpec, Severity, ToolSpec


# --------------------------------------------------------------------------
# jwt_analyzer
# --------------------------------------------------------------------------

def _b64url_decode(segment: str) -> bytes:
    segment = segment.strip()
    segment += "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment.encode("ascii"))


_SENSITIVE_CLAIMS = {"password", "passwd", "pwd", "ssn", "credit_card",
                     "card_number", "cvv", "secret", "private_key", "pin"}


class JwtAnalyzerAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="jwt_analyzer",
        category="crypto",
        description="Decode and audit a JWT offline: alg=none, expiry, "
                    "dangerous header params (kid/jku/x5u), sensitive claims; "
                    "optionally verify an HS* signature with a supplied secret.",
        kind="builtin",
        network=False,
        target_param="token",
        params=[
            ParamSpec("token", "string", required=True,
                      description="JWT to analyse (offline)"),
            ParamSpec("secret", "string", default="",
                      description="Optional HMAC secret to verify HS256/384/512 "
                                  "signature against"),
        ],
    )

    def run_local(self, ctx, params):
        token = get_str(params, "token").strip()
        secret = get_str(params, "secret")
        label = "jwt"
        parts = token.split(".")
        if len(parts) != 3:
            return [self.finding(
                label, "Malformed JWT", Severity.MEDIUM,
                f"A JWT has 3 dot-separated segments; this value has "
                f"{len(parts)}. It is not a JWT (or is truncated).",
                evidence=f"segments={len(parts)} length={len(token)}")]
        header_b64, payload_b64, signature_b64 = parts
        try:
            header = json.loads(_b64url_decode(header_b64))
            payload = json.loads(_b64url_decode(payload_b64))
            if not isinstance(header, dict) or not isinstance(payload, dict):
                raise ValueError("header/payload are not JSON objects")
        except Exception as exc:
            return [self.finding(
                label, "JWT segments do not decode", Severity.MEDIUM,
                "Header/payload are not valid base64url JSON.",
                evidence=str(exc))]

        findings = []
        alg = str(header.get("alg", ""))
        findings.append(self.finding(
            label, "JWT decoded", Severity.INFO,
            f"alg={alg or '(missing)'} typ={header.get('typ', '(missing)')} "
            f"claims={sorted(payload.keys())}",
            evidence=json.dumps({"header": header,
                                 "payload_keys": sorted(payload.keys())})[:1000]))

        if not alg:
            findings.append(self.finding(
                label, "JWT header has no alg", Severity.HIGH,
                "Without an alg the verifier's behaviour is undefined; "
                "some libraries accept unsigned tokens."))
        elif alg.lower() == "none":
            findings.append(self.finding(
                label, "JWT uses alg=none (unsigned)", Severity.CRITICAL,
                "alg=none tokens carry no signature; anyone can forge "
                "claims (e.g. admin) if the verifier accepts them. "
                "Reject none explicitly and pin the expected algorithm."))
        elif alg.upper().startswith("HS"):
            findings.append(self.finding(
                label, f"JWT uses symmetric signing ({alg})", Severity.INFO,
                "HMAC signing means every verifier holds the signing "
                "secret; a weak secret can be brute-forced offline from "
                "one captured token. Use a long random secret or RS256/"
                "ES256 for multi-party verification."))
        if alg.lower() != "none" and not signature_b64:
            findings.append(self.finding(
                label, "JWT signature segment is empty", Severity.HIGH,
                f"alg={alg} but no signature is present; a lax verifier "
                "might accept this unsigned token."))

        kid = str(header.get("kid", ""))
        if kid and re.search(r"(\.\./|/etc/|['\";]|--|\bunion\b|\bselect\b)",
                             kid, re.IGNORECASE):
            findings.append(self.finding(
                label, "Suspicious JWT kid header", Severity.MEDIUM,
                "kid contains path-traversal/SQL metacharacters; if the "
                "server uses kid to look up keys unsafely this enables "
                "key confusion or injection.", evidence=f"kid={kid[:200]}"))
        for param_name in ("jku", "x5u"):
            if header.get(param_name):
                findings.append(self.finding(
                    label, f"JWT header carries {param_name} URL",
                    Severity.MEDIUM,
                    f"{param_name} tells the verifier where to fetch keys; "
                    "if the server follows attacker-supplied URLs, forged "
                    "tokens verify against attacker keys. Pin trusted key "
                    "sources.", evidence=f"{param_name}={header[param_name]}"))
        if "typ" not in header:
            findings.append(self.finding(
                label, "JWT header has no typ", Severity.INFO,
                "typ is optional but its absence can aid cross-protocol "
                "confusion."))

        now = datetime.datetime.now(datetime.timezone.utc).timestamp()
        exp = payload.get("exp")
        if exp is None:
            findings.append(self.finding(
                label, "JWT has no expiry (exp)", Severity.MEDIUM,
                "A token without exp never expires; if leaked it works "
                "forever. Set a short exp and use refresh rotation."))
        elif isinstance(exp, (int, float)):
            if exp < now:
                findings.append(self.finding(
                    label, "JWT is expired", Severity.INFO,
                    f"exp is {int(now - exp)} seconds in the past; a "
                    "correct verifier rejects this token.",
                    evidence=f"exp={int(exp)}"))
            elif exp - now > 365 * 86400:
                findings.append(self.finding(
                    label, "JWT expiry is over a year away", Severity.LOW,
                    "Very long-lived tokens widen the impact of leakage.",
                    evidence=f"exp={int(exp)} "
                             f"({int((exp - now) / 86400)} days left)"))
        iat = payload.get("iat")
        if isinstance(iat, (int, float)) and iat > now + 300:
            findings.append(self.finding(
                label, "JWT issued in the future (iat)", Severity.LOW,
                "iat is ahead of the current time; clock skew or a forged/"
                "misconfigured issuer.", evidence=f"iat={int(iat)}"))
        for claim in payload:
            if claim.lower() in _SENSITIVE_CLAIMS:
                findings.append(self.finding(
                    label, f"Sensitive claim in JWT payload: {claim}",
                    Severity.MEDIUM,
                    "JWT payloads are only base64-encoded, not encrypted; "
                    "anyone holding the token can read this claim."))
        if "iss" not in payload:
            findings.append(self.finding(
                label, "JWT has no issuer (iss)", Severity.INFO,
                "Without iss/aud checks, tokens from other systems may be "
                "accepted (confused deputy)."))
        role_claims = {k: payload[k] for k in ("role", "roles", "admin",
                                               "is_admin", "scope", "scp")
                       if k in payload}
        if role_claims:
            findings.append(self.finding(
                label, "JWT carries authorisation claims", Severity.INFO,
                "Authorisation data in the token: "
                + ", ".join(f"{k}={v!r}" for k, v in role_claims.items())
                + ". Ensure the verifier checks the signature before "
                  "trusting these."))

        if secret:
            digestmod = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
                         "HS512": hashlib.sha512}.get(alg.upper())
            if digestmod is None:
                findings.append(self.finding(
                    label, "Secret supplied but alg is not HMAC",
                    Severity.INFO,
                    f"alg={alg}; HMAC verification does not apply."))
            else:
                signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
                expected = hmac.new(secret.encode(), signing_input,
                                    digestmod).digest()
                try:
                    actual = _b64url_decode(signature_b64)
                except Exception:
                    actual = b""
                if hmac.compare_digest(expected, actual):
                    findings.append(self.finding(
                        label, "JWT signature verifies with supplied secret",
                        Severity.INFO,
                        "The HMAC signature is valid for the secret you "
                        "provided."))
                else:
                    findings.append(self.finding(
                        label, "JWT signature does NOT verify with supplied "
                               "secret", Severity.MEDIUM,
                        "Either the secret is wrong or the token was "
                        "tampered with / signed by someone else."))
        return findings


# --------------------------------------------------------------------------
# hash_identifier
# --------------------------------------------------------------------------

_HEX_CANDIDATES = {
    8: ["CRC32", "Adler32"],
    16: ["MySQL323 (old)", "half-MD5"],
    32: ["MD5", "NTLM", "MD4"],
    40: ["SHA-1", "MySQL41 (without leading *)", "RIPEMD-160"],
    56: ["SHA-224", "SHA3-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s-256"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"],
}
_WEAK_FAST = {"MD5", "SHA-1", "NTLM", "MD4", "MySQL323 (old)"}


class HashIdentifierAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="hash_identifier",
        category="crypto",
        description="Identify a hash/digest format offline (MD5/SHA family, "
                    "bcrypt, argon2, scrypt, crypt formats, NTLM, MySQL...) "
                    "and flag weak/fast password hashing. No cracking.",
        kind="builtin",
        network=False,
        target_param="hash",
        params=[
            ParamSpec("hash", "string", required=True,
                      description="Hash value to identify (offline)"),
        ],
    )

    def run_local(self, ctx, params):
        value = get_str(params, "hash").strip()
        label = "hash"
        if not value:
            return [self.finding(label, "Empty hash value", Severity.LOW)]
        # Strip a leading "username:" from shadow-style dumps.
        if ":" in value and not value.startswith("$"):
            head, _, tail = value.partition(":")
            if tail and " " not in head and len(head) <= 64:
                value = tail.strip()

        findings = []

        def identified(names, severity=Severity.INFO, note="", evidence=None):
            findings.append(self.finding(
                label, "Hash identified: " + " / ".join(names), severity,
                note or "Format matches: " + ", ".join(names) + ".",
                evidence=evidence if evidence is not None
                else f"length={len(value)} prefix={value[:12]}"))

        m = re.match(r"^\$2([aby])\$(\d{2})\$[./A-Za-z0-9]{53}$", value)
        if m:
            cost = int(m.group(2))
            identified([f"bcrypt ($2{m.group(1)}$)"],
                       Severity.LOW if cost < 12 else Severity.INFO,
                       f"bcrypt with cost factor {cost}."
                       + (" Below the current recommended minimum of 12; "
                          "raise the cost on next login." if cost < 12
                          else " Cost looks acceptable."))
            return findings
        m = re.match(r"^\$argon2(id|i|d)\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$",
                     value)
        if m:
            memory_kib, iterations = int(m.group(3)), int(m.group(4))
            weak = memory_kib < 19456 or iterations < 2
            identified([f"Argon2{m.group(1)}"],
                       Severity.LOW if weak else Severity.INFO,
                       f"Argon2{m.group(1)} m={memory_kib} KiB t={iterations} "
                       f"p={m.group(5)}."
                       + (" Parameters are below OWASP minimums "
                          "(m>=19 MiB, t>=2)." if weak
                          else " Parameters look reasonable."))
            return findings
        if value.startswith("$7$"):
            identified(["scrypt (crypt format)"],
                       note="scrypt in modular crypt format; a memory-hard "
                            "KDF suitable for passwords.")
            return findings
        crypt_formats = {
            "$1$": ("md5crypt", Severity.HIGH,
                    "md5crypt is fast and obsolete for password storage."),
            "$5$": ("SHA-256 crypt", Severity.MEDIUM,
                    "SHA-256 crypt is a fast hash; prefer bcrypt/argon2."),
            "$6$": ("SHA-512 crypt", Severity.MEDIUM,
                    "SHA-512 crypt is a fast hash; check the rounds= value "
                    "and prefer bcrypt/argon2."),
            "$apr1$": ("Apache md5crypt (apr1)", Severity.HIGH,
                       "Apache's MD5-based htpasswd format is fast and "
                       "obsolete."),
            "$P$": ("phpass (WordPress)", Severity.MEDIUM,
                    "phpass portable hash (iterated MD5); WordPress now "
                    "prefers bcrypt."),
            "$H$": ("phpass (phpBB)", Severity.MEDIUM,
                    "phpass portable hash (iterated MD5)."),
        }
        for prefix, (name, severity, note) in crypt_formats.items():
            if value.startswith(prefix):
                rounds = re.search(r"rounds=(\d+)", value)
                identified([name], severity,
                           note + (f" rounds={rounds.group(1)}."
                                   if rounds else ""))
                return findings
        if value.startswith("pbkdf2_") or value.startswith("pbkdf2:"):
            iterations = re.search(r"[:$](\d+)[:$]", value)
            count = int(iterations.group(1)) if iterations else 0
            identified(["PBKDF2"],
                       Severity.LOW if 0 < count < 600000 else Severity.INFO,
                       f"PBKDF2 with {count or 'unknown'} iterations."
                       + (" OWASP recommends >=600k for PBKDF2-HMAC-SHA256."
                          if 0 < count < 600000 else ""))
            return findings
        if re.fullmatch(r"\*[0-9A-Fa-f]{40}", value):
            identified(["MySQL41"], Severity.HIGH,
                       "MySQL 4.1+ password hash (double SHA-1, unsalted, "
                       "fast). Not suitable for password storage.")
            return findings
        if re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value):
            identified(["UUID (not a hash)"], Severity.INFO,
                       "This is a UUID, not a cryptographic hash.")
            return findings
        if value.count(".") == 2 and all(
                re.fullmatch(r"[A-Za-z0-9_-]*", p) for p in value.split(".")):
            identified(["JWT (use jwt_analyzer)"], Severity.INFO,
                       "Three base64url segments: this looks like a JWT, "
                       "not a hash.")
            return findings
        if re.fullmatch(r"[0-9a-fA-F]+", value):
            candidates = _HEX_CANDIDATES.get(len(value))
            if candidates:
                weak = [c for c in candidates if c in _WEAK_FAST]
                if weak and len(value) in (32, 40):
                    identified(
                        candidates, Severity.HIGH,
                        "Fast, unsalted hash. If this stores a password it "
                        "can be brute-forced at billions of guesses/second "
                        "on a GPU; migrate to bcrypt/argon2. MD5/SHA-1 are "
                        "also collision-broken for integrity use.")
                elif len(value) == 8:
                    identified(candidates, Severity.INFO,
                               "32-bit checksum, not a cryptographic hash.")
                else:
                    identified(
                        candidates, Severity.INFO,
                        "Hex digest of this length. Fine as a checksum/"
                        "fingerprint; as a password hash it is unsalted "
                        "and fast, so use bcrypt/argon2 for passwords.")
                return findings
            findings.append(self.finding(
                label, "Unrecognised hex string", Severity.INFO,
                f"{len(value)} hex characters does not match a common "
                "digest length.", evidence=f"length={len(value)}"))
            return findings
        if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value) and len(value) % 4 == 0:
            try:
                raw_len = len(base64.b64decode(value))
            except Exception:
                raw_len = 0
            if raw_len:
                identified(["base64-encoded data"],
                           Severity.INFO,
                           f"Valid base64 decoding to {raw_len} bytes; may "
                           "be a raw digest (e.g. {16: 'MD5', 20: 'SHA-1', "
                           "32: 'SHA-256', 64: 'SHA-512'}.get(raw_len, "
                           "'unknown algorithm')) or other binary data.")
                return findings
        findings.append(self.finding(
            label, "Hash format not recognised", Severity.INFO,
            "No known hash format matched. It may be salted/peppered, a "
            "custom format, or not a hash at all.",
            evidence=f"length={len(value)}"))
        return findings


# --------------------------------------------------------------------------
# password_strength
# --------------------------------------------------------------------------

_COMMON_PASSWORDS = {
    "password", "123456", "123456789", "12345", "12345678", "qwerty",
    "1234567", "111111", "1234567890", "123123", "abc123", "1234",
    "password1", "iloveyou", "1q2w3e4r", "000000", "qwerty123", "zaq12wsx",
    "dragon", "sunshine", "princess", "letmein", "654321", "monkey",
    "27653", "1qaz2wsx", "123321", "qwertyuiop", "superman", "asdfghjkl",
    "master", "hello", "freedom", "whatever", "qazwsx", "trustno1",
    "football", "baseball", "welcome", "login", "admin", "passw0rd",
    "shadow", "ashley", "michael", "ninja", "mustang", "password123",
    "pakistan", "karachi", "lahore", "islamabad", "cricket", "allah",
}
_DICTIONARY_WORDS = [
    "password", "welcome", "secret", "admin", "login", "computer",
    "internet", "security", "dragon", "monkey", "sunshine", "princess",
    "football", "baseball", "superman", "batman", "shadow", "master",
    "killer", "hunter", "charlie", "thomas", "jordan", "michael",
    "hockey", "ranger", "starwars", "pokemon", "naruto", "lol123",
    "pakistan", "cricket", "karachi", "lahore", "islamabad",
]
_KEYBOARD_WALKS = ["qwerty", "qwertz", "azerty", "asdf", "zxcv", "1234",
                   "12345", "123456", "1q2w3e", "qazwsx", "abcd", "aaaa"]
_LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a",
                           "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})


def _human_duration(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    units = [("year", 365.25 * 86400), ("day", 86400), ("hour", 3600),
             ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if value >= 1e6:
                return f"~{value:.1e} {name}s"
            return f"~{value:,.0f} {name}" + ("s" if value != 1 else "")
    return "instantly"


class PasswordStrengthAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="password_strength",
        category="crypto",
        description="Estimate password strength offline: entropy, common/"
                    "dictionary/keyboard/sequence patterns, crack-time "
                    "estimates. The password is never echoed back.",
        kind="builtin",
        network=False,
        target_param="password",
        params=[
            ParamSpec("password", "string", required=True,
                      description="Password to assess (offline, never echoed)"),
        ],
    )

    def run_local(self, ctx, params):
        password = get_str(params, "password")
        label = "password"
        if not password:
            return [self.finding(label, "Empty password", Severity.CRITICAL,
                                 "An empty password provides no protection.")]
        findings = []
        length = len(password)
        classes = {
            "lowercase": any(c.islower() for c in password),
            "uppercase": any(c.isupper() for c in password),
            "digits": any(c.isdigit() for c in password),
            "symbols": any(not c.isalnum() and not c.isspace()
                           for c in password),
            "spaces": any(c.isspace() for c in password),
        }
        pool = (26 * classes["lowercase"] + 26 * classes["uppercase"]
                + 10 * classes["digits"] + 33 * classes["symbols"]
                + 1 * classes["spaces"])
        entropy = length * math.log2(pool) if pool > 1 else 0.0

        lowered = password.lower()
        deleeted = lowered.translate(_LEET_MAP)
        penalty = 0.0
        is_common = lowered in _COMMON_PASSWORDS or deleeted in _COMMON_PASSWORDS
        if is_common:
            penalty = entropy  # effectively zero strength
            findings.append(self.finding(
                label, "Password is on the common-password list",
                Severity.CRITICAL,
                "This password (or a leetspeak variant) appears in "
                "breach-corpus top lists and will be tried in the first "
                "seconds of any attack."))
        dict_hits = [w for w in _DICTIONARY_WORDS
                     if w in deleeted and w != deleeted]
        if dict_hits and not is_common:
            penalty += 12 * len(dict_hits)
            findings.append(self.finding(
                label, "Password contains dictionary word(s)", Severity.LOW,
                "Contains recognisable word(s): "
                + ", ".join(sorted(set(dict_hits)))
                + ". Dictionary attacks try these with common mutations."))
        walks = [w for w in _KEYBOARD_WALKS if w in lowered]
        if walks and not is_common:
            penalty += 10
            findings.append(self.finding(
                label, "Password contains a keyboard walk / sequence",
                Severity.LOW,
                "Sequences like qwerty/1234/asdf are tried early by "
                "cracking rules."))
        if re.search(r"(.)\1{2,}", password):
            penalty += 6
            findings.append(self.finding(
                label, "Password repeats characters", Severity.INFO,
                "Runs of the same character add little strength."))
        if re.search(r"(19|20)\d{2}", password):
            penalty += 6
            findings.append(self.finding(
                label, "Password contains a year-like number", Severity.INFO,
                "Years/dates are guessed early, especially birth years."))
        if length < 8:
            findings.append(self.finding(
                label, "Password is shorter than 8 characters",
                Severity.HIGH,
                "Short passwords fall to brute force regardless of "
                "complexity. Use at least 12-16 characters (a passphrase "
                "is easier to remember)."))
        elif length < 12:
            findings.append(self.finding(
                label, "Password is shorter than 12 characters",
                Severity.LOW,
                "Length is the cheapest strength: 16+ characters or a "
                "multi-word passphrase is recommended."))
        if sum(classes.values()) == 1 and length < 16:
            findings.append(self.finding(
                label, "Password uses a single character class",
                Severity.LOW,
                "Only one of lowercase/uppercase/digits/symbols is used, "
                "shrinking the search space."))

        effective = max(0.0, entropy - penalty)
        guesses = 2 ** max(0.0, effective - 1)
        crack_fast = _human_duration(guesses / 1e10)   # GPU vs fast hash
        crack_bcrypt = _human_duration(guesses / 1e4)  # GPU vs bcrypt
        if effective < 28:
            severity, verdict = Severity.CRITICAL, "very weak"
        elif effective < 40:
            severity, verdict = Severity.HIGH, "weak"
        elif effective < 60:
            severity, verdict = Severity.MEDIUM, "moderate"
        elif effective < 80:
            severity, verdict = Severity.LOW, "strong"
        else:
            severity, verdict = Severity.INFO, "very strong"
        findings.insert(0, self.finding(
            label, f"Password strength: {verdict}", severity,
            f"Estimated effective entropy {effective:.0f} bits "
            f"(raw {entropy:.0f} bits, length {length}, classes: "
            + ", ".join(k for k, v in classes.items() if v)
            + f"). Offline crack time if leaked as a fast hash: "
              f"{crack_fast}; as bcrypt: {crack_bcrypt}.",
            evidence=f"length={length} pool={pool} "
                     f"raw_entropy={entropy:.1f} effective={effective:.1f}"))
        return findings


# --------------------------------------------------------------------------
# ip_intel_offline
# --------------------------------------------------------------------------

_SPECIAL_RANGES = [
    ("100.64.0.0/10", "CGNAT shared address space (RFC 6598)"),
    ("192.0.2.0/24", "TEST-NET-1 documentation range (RFC 5737)"),
    ("198.51.100.0/24", "TEST-NET-2 documentation range (RFC 5737)"),
    ("203.0.113.0/24", "TEST-NET-3 documentation range (RFC 5737)"),
    ("198.18.0.0/15", "benchmarking range (RFC 2544)"),
    ("240.0.0.0/4", "reserved for future use (RFC 1112)"),
    ("2001:db8::/32", "IPv6 documentation range (RFC 3849)"),
    ("fc00::/7", "IPv6 unique-local address (ULA)"),
    ("fe80::/10", "IPv6 link-local"),
]


class IpIntelOfflineAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="ip_intel_offline",
        category="network",
        description="Classify an IP address offline: private/public, "
                    "loopback, reserved, CGNAT, documentation ranges, "
                    "multicast, IPv4-mapped IPv6, reverse-DNS name form.",
        kind="builtin",
        network=False,
        target_param="ip",
        params=[
            ParamSpec("ip", "string", required=True,
                      description="IP address to classify (offline)"),
        ],
    )

    def run_local(self, ctx, params):
        raw = get_str(params, "ip").strip()
        try:
            ip = ipaddress.ip_address(raw.split("%")[0])
        except ValueError:
            return [self.finding(
                raw, "Not a valid IP address", Severity.LOW,
                "Input does not parse as an IPv4 or IPv6 address. This "
                "tool is offline and does not resolve hostnames.",
                evidence=raw[:100])]

        traits = []
        if ip.is_loopback:
            traits.append("loopback")
        if ip.is_private and not ip.is_loopback:
            traits.append("private (RFC 1918 / ULA)")
        if ip.is_link_local:
            traits.append("link-local")
        if ip.is_multicast:
            traits.append("multicast")
        if ip.is_reserved:
            traits.append("reserved")
        if ip.is_unspecified:
            traits.append("unspecified (0.0.0.0/::)")
        if isinstance(ip, ipaddress.IPv4Address) and \
                str(ip) == "255.255.255.255":
            traits.append("limited broadcast")
        special = [label for network, label in _SPECIAL_RANGES
                   if ip.version == ipaddress.ip_network(network).version
                   and ip in ipaddress.ip_network(network)]
        traits.extend(special)
        is_public = ip.is_global and not special
        if is_public:
            traits.append("public / globally routable")

        findings = [self.finding(
            str(ip),
            f"IPv{ip.version} address: "
            + ("public" if is_public else ", ".join(traits) or "special-use"),
            Severity.INFO,
            f"{ip} is " + ("a public, globally routable address."
                           if is_public else
                           "not a normal public address: "
                           + "; ".join(traits) + "."),
            evidence=f"ip={ip} version={ip.version} "
                     f"reverse_pointer={ip.reverse_pointer} "
                     f"is_global={ip.is_global} is_private={ip.is_private}")]

        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped:
                findings.append(self.finding(
                    str(ip), "IPv4-mapped IPv6 address", Severity.INFO,
                    f"This embeds IPv4 address {ip.ipv4_mapped}; check "
                    "that allowlists/SSRF filters treat both forms the "
                    "same way.", evidence=str(ip.ipv4_mapped)))
            if ip.sixtofour:
                findings.append(self.finding(
                    str(ip), "6to4 IPv6 address", Severity.INFO,
                    f"6to4 address embedding IPv4 {ip.sixtofour}."))
            if ip.teredo:
                findings.append(self.finding(
                    str(ip), "Teredo IPv6 address", Severity.INFO,
                    "Teredo tunnelling address; embedded IPv4 details "
                    f"available."))
        if ip.is_private and not ip.is_loopback and not special:
            findings.append(self.finding(
                str(ip), "Private address", Severity.INFO,
                "RFC 1918/ULA space: reachable only inside a private "
                "network. If this appears in a public-facing context "
                "(redirect, webhook, SSRF target), treat it as an "
                "internal-network indicator."))
        return findings


# --------------------------------------------------------------------------
# email_header_analyzer
# --------------------------------------------------------------------------

def _domain_of(address: str) -> str:
    match = re.search(r"@([A-Za-z0-9.-]+)", address or "")
    return match.group(1).lower().rstrip(".>") if match else ""


def _registrable(domain: str) -> str:
    parts = domain.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


class EmailHeaderAnalyzerAdapter(BuiltinAdapter):
    spec = ToolSpec(
        name="email_header_analyzer",
        category="email",
        description="Analyse raw email headers offline: SPF/DKIM/DMARC "
                    "Authentication-Results, From/Return-Path/Reply-To "
                    "alignment, Received chain, Message-ID domain.",
        kind="builtin",
        network=False,
        target_param="headers",
        params=[
            ParamSpec("headers", "string", required=True,
                      description="Raw email header block (offline)"),
        ],
    )

    def run_local(self, ctx, params):
        raw = get_str(params, "headers")
        label = "email-headers"
        if not raw.strip():
            return [self.finding(label, "No headers supplied", Severity.LOW)]
        msg = email.message_from_string(raw, policy=email.policy.default)
        findings = []

        from_addr = str(msg.get("From", ""))
        from_domain = _domain_of(from_addr)
        return_path = str(msg.get("Return-Path", ""))
        reply_to = str(msg.get("Reply-To", ""))
        findings.append(self.finding(
            label, "Message identity", Severity.INFO,
            f"From: {from_addr or '(missing)'}; "
            f"Return-Path: {return_path or '(missing)'}; "
            f"Reply-To: {reply_to or '(none)'}; "
            f"Subject: {msg.get('Subject', '(missing)')}",
            evidence=f"from_domain={from_domain}"))

        # Authentication-Results
        auth_results = msg.get_all("Authentication-Results", [])
        if not auth_results:
            findings.append(self.finding(
                label, "No Authentication-Results header", Severity.LOW,
                "The receiving server recorded no SPF/DKIM/DMARC verdicts "
                "(or they were stripped). Authenticity cannot be confirmed "
                "from these headers."))
        seen_mechanisms = set()
        for header_value in auth_results:
            text = str(header_value)
            for mechanism in ("spf", "dkim", "dmarc"):
                for result in re.findall(rf"\b{mechanism}\s*=\s*(\w+)", text,
                                         re.IGNORECASE):
                    seen_mechanisms.add(mechanism)
                    result = result.lower()
                    if result == "pass":
                        findings.append(self.finding(
                            label, f"{mechanism.upper()} authentication passed",
                            Severity.INFO,
                            f"Authentication-Results reports {mechanism}=pass.",
                            evidence=text[:500]))
                    elif result in ("fail", "hardfail"):
                        findings.append(self.finding(
                            label, f"{mechanism.upper()} authentication FAILED",
                            Severity.HIGH,
                            f"Authentication-Results reports "
                            f"{mechanism}={result}: the message is not "
                            "authorised by the claimed domain. Strong "
                            "spoofing/phishing indicator.",
                            evidence=text[:500]))
                    elif result in ("softfail", "neutral", "none",
                                    "temperror", "permerror"):
                        findings.append(self.finding(
                            label,
                            f"{mechanism.upper()} result: {result}",
                            Severity.MEDIUM if result != "none"
                            else Severity.LOW,
                            f"Authentication-Results reports "
                            f"{mechanism}={result}; the sender domain's "
                            "policy did not positively authenticate this "
                            "message.", evidence=text[:500]))
        if auth_results and "dmarc" not in seen_mechanisms:
            findings.append(self.finding(
                label, "No DMARC verdict recorded", Severity.LOW,
                "Authentication-Results has no dmarc= result, so alignment "
                "with the From domain was not evaluated/reported."))

        # Alignment checks
        rp_domain = _domain_of(return_path)
        if from_domain and rp_domain and \
                _registrable(from_domain) != _registrable(rp_domain):
            findings.append(self.finding(
                label, "Return-Path domain does not match From domain",
                Severity.MEDIUM,
                f"From domain {from_domain} vs Return-Path (envelope "
                f"sender) domain {rp_domain}. Legitimate bulk mail can do "
                "this, but it is also how spoofed mail looks when SPF "
                "passes for the attacker's domain.",
                evidence=f"From={from_addr} Return-Path={return_path}"))
        rt_domain = _domain_of(reply_to)
        if from_domain and rt_domain and \
                _registrable(from_domain) != _registrable(rt_domain):
            findings.append(self.finding(
                label, "Reply-To domain differs from From domain",
                Severity.MEDIUM,
                f"Replies go to {rt_domain}, not {from_domain}. A classic "
                "business-email-compromise pattern: the display sender "
                "looks right, replies land with the attacker.",
                evidence=f"From={from_addr} Reply-To={reply_to}"))
        message_id = str(msg.get("Message-ID", ""))
        mid_domain = _domain_of(message_id)
        if from_domain and mid_domain and \
                _registrable(from_domain) != _registrable(mid_domain):
            findings.append(self.finding(
                label, "Message-ID domain differs from From domain",
                Severity.LOW,
                f"Message-ID domain {mid_domain} vs From {from_domain}; "
                "common with third-party senders, worth a look otherwise.",
                evidence=f"Message-ID={message_id}"))
        if not message_id:
            findings.append(self.finding(
                label, "Missing Message-ID header", Severity.LOW,
                "Legitimate mail almost always carries a Message-ID; its "
                "absence is a spam/forgery signal."))

        dkim_sig = msg.get("DKIM-Signature")
        if dkim_sig:
            d_match = re.search(r"\bd=([^;\s]+)", str(dkim_sig))
            d_domain = d_match.group(1).lower() if d_match else ""
            findings.append(self.finding(
                label, "DKIM-Signature present", Severity.INFO,
                f"Signed by domain {d_domain or '(unparsed)'}"
                + (" (aligned with From)." if d_domain and from_domain
                   and _registrable(d_domain) == _registrable(from_domain)
                   else " (NOT aligned with From domain)." if d_domain
                   else "."),
                evidence=str(dkim_sig)[:300]))
        else:
            findings.append(self.finding(
                label, "No DKIM-Signature header", Severity.LOW,
                "The message is not DKIM-signed (or the signature was "
                "stripped), so integrity/origin cannot be verified "
                "cryptographically."))

        received = msg.get_all("Received", [])
        findings.append(self.finding(
            label, "Received chain", Severity.INFO,
            f"{len(received)} Received hop(s) recorded. The bottom-most "
            "hop is closest to the origin; forged headers can be added "
            "below the receiving server's own stamp, so trust only hops "
            "added by infrastructure you control.",
            evidence="\n".join(str(r)[:200] for r in received[:10])))
        x_mailer = msg.get("X-Mailer") or msg.get("User-Agent")
        if x_mailer:
            findings.append(self.finding(
                label, "Sending software disclosed", Severity.INFO,
                f"X-Mailer/User-Agent: {x_mailer}",
                evidence=str(x_mailer)[:200]))
        return findings


CRYPTO_ADAPTER_CLASSES = [
    JwtAnalyzerAdapter,
    HashIdentifierAdapter,
    PasswordStrengthAdapter,
    IpIntelOfflineAdapter,
    EmailHeaderAnalyzerAdapter,
]
