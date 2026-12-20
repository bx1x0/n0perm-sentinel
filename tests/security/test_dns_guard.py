"""DNS rebinding guard tests (fake resolver only, no network)."""
import pytest

from sentinel.core.dns_guard import (
    DnsGuardError, PinnedResolution, check_host, classify_ip,
    is_blocked_ip, recheck, validate_host, validate_url, verify_pinned,
)
from sentinel.core.scope import Scope

PUBLIC = "93.184.216.34"
PUBLIC2 = "93.184.216.35"


def resolver(mapping):
    def resolve(host):
        if host not in mapping:
            raise OSError(f"NXDOMAIN {host}")
        return list(mapping[host])
    return resolve


def sequence_resolver(sequence):
    """Resolver returning each answer set in turn (rebinding sim)."""
    calls = {"n": 0}

    def resolve(host):
        index = min(calls["n"], len(sequence) - 1)
        calls["n"] += 1
        return list(sequence[index])
    return resolve


# -- classification ------------------------------------------------------------

@pytest.mark.parametrize("ip,category", [
    (PUBLIC, "global"), ("8.8.8.8", "global"),
    ("10.0.0.1", "private"), ("172.16.0.5", "private"),
    ("192.168.1.1", "private"), ("127.0.0.1", "loopback"),
    ("::1", "loopback"), ("169.254.1.1", "link_local"),
    ("fe80::1", "link_local"), ("169.254.169.254", "metadata"),
    ("fd00:ec2::254", "metadata"), ("100.100.100.200", "metadata"),
    ("224.0.0.1", "multicast"), ("0.0.0.0", "unspecified"),
    ("::ffff:127.0.0.1", "loopback"),  # v4-mapped unwrapped
    ("not-an-ip", "invalid"), ("", "invalid"), (None, "invalid"),
])
def test_classify_ip(ip, category):
    assert classify_ip(ip) == category


def test_is_blocked_ip_rules():
    assert is_blocked_ip(PUBLIC)[0] is False
    assert is_blocked_ip("10.0.0.1")[0] is True
    assert is_blocked_ip("10.0.0.1", allow_private=True)[0] is False
    # Metadata ignores allow_private; only explicit scope permits it.
    assert is_blocked_ip("169.254.169.254", allow_private=True)[0] is True
    scope = Scope(ips=["169.254.169.254"])
    assert is_blocked_ip("169.254.169.254", scope=scope)[0] is False
    # Multicast/unspecified stay blocked even with allow_private.
    assert is_blocked_ip("224.0.0.1", allow_private=True)[0] is True
    assert is_blocked_ip("0.0.0.0", allow_private=True)[0] is True


# -- validate_host happy paths ---------------------------------------------------

def test_public_host_pinned():
    pinned = validate_host("example.com",
                           resolver=resolver({"example.com": [PUBLIC]}))
    assert pinned.host == "example.com"
    assert pinned.ips == (PUBLIC,)
    assert pinned.primary_ip == PUBLIC
    assert pinned.to_dict() == {"host": "example.com", "ips": [PUBLIC]}


def test_answers_deduped_and_normalized():
    pinned = validate_host(
        "EXAMPLE.com.",
        resolver=resolver({"example.com": [PUBLIC, PUBLIC, PUBLIC2]}))
    assert pinned.ips == (PUBLIC, PUBLIC2)


def test_ip_literal_skips_resolver():
    def explode(host):
        raise AssertionError("resolver must not be called for literals")

    assert validate_host(PUBLIC, resolver=explode).ips == (PUBLIC,)
    assert validate_host(f"{PUBLIC}:8080", resolver=explode).ips == (PUBLIC,)
    assert validate_host("https://example.com/x",
                         resolver=resolver({"example.com": [PUBLIC]})).host \
        == "example.com"


def test_allowlisted_private_allowed_via_scope():
    scope = Scope(domains=["internal.example.com"], cidrs=["10.0.0.0/8"])
    pinned = validate_host(
        "internal.example.com", scope=scope,
        resolver=resolver({"internal.example.com": ["10.1.2.3"]}))
    assert pinned.ips == ("10.1.2.3",)


def test_allow_private_flag_allows_private():
    pinned = validate_host("lab.local", allow_private=True,
                           resolver=resolver({"lab.local": ["192.168.1.10"]}))
    assert pinned.ips == ("192.168.1.10",)


def test_localhost_with_allow_localhost_scope():
    scope = Scope(allow_localhost=True)
    pinned = validate_host("localhost", scope=scope,
                           resolver=resolver({}))
    assert pinned.ips == ("127.0.0.1",)


# -- rebinding / blocked answers ---------------------------------------------------

@pytest.mark.parametrize("answers", [
    ["10.0.0.1"], ["127.0.0.1"], ["169.254.169.254"], ["::1"],
    ["192.168.0.1"], ["0.0.0.0"], ["224.0.0.1"],
    [PUBLIC, "10.0.0.1"],        # mixed answers: worst decides
    ["10.0.0.1", PUBLIC],
    [PUBLIC, "169.254.169.254"],  # metadata hidden among public
])
def test_blocked_answers_rejected(answers):
    with pytest.raises(DnsGuardError):
        validate_host("example.com",
                      resolver=resolver({"example.com": answers}))


def test_hostname_in_scope_does_not_authorize_private_answer():
    scope = Scope(domains=["example.com"])
    with pytest.raises(DnsGuardError, match="rebinding"):
        validate_host("example.com", scope=scope,
                      resolver=resolver({"example.com": ["10.0.0.1"]}))


def test_metadata_blocked_even_with_allow_private():
    with pytest.raises(DnsGuardError):
        validate_host("example.com", allow_private=True,
                      resolver=resolver(
                          {"example.com": ["169.254.169.254"]}))


def test_localhost_blocked_without_scope():
    with pytest.raises(DnsGuardError):
        validate_host("localhost", resolver=resolver({}))
    with pytest.raises(DnsGuardError):
        validate_host("127.0.0.1", resolver=resolver({}))


# -- scope authorization ------------------------------------------------------------

def test_scope_hostname_covers_global_answers():
    scope = Scope(domains=["example.com"])
    pinned = validate_host("example.com", scope=scope,
                           resolver=resolver({"example.com": [PUBLIC]}))
    assert pinned.ips == (PUBLIC,)


def test_scope_ip_covers_unlisted_hostname():
    scope = Scope(ips=[PUBLIC])
    pinned = validate_host("other.example.net", scope=scope,
                           resolver=resolver(
                               {"other.example.net": [PUBLIC]}))
    assert pinned.ips == (PUBLIC,)


def test_out_of_scope_host_and_ips_rejected():
    scope = Scope(domains=["example.com"])
    with pytest.raises(DnsGuardError, match="out of scope"):
        validate_host("evil.com", scope=scope,
                      resolver=resolver({"evil.com": [PUBLIC]}))
    # One in-scope IP + one not: not fully authorized.
    scope = Scope(ips=[PUBLIC])
    with pytest.raises(DnsGuardError, match="out of scope"):
        validate_host("evil.com", scope=scope,
                      resolver=resolver({"evil.com": [PUBLIC, PUBLIC2]}))


# -- malformed / resolver failures ---------------------------------------------------

@pytest.mark.parametrize("host", ["", "  ", None, 42, "exa mple.com",
                                  "example..com", ".example.com",
                                  "example.com:99999", "user@example.com",
                                  "example.com\\@evil.com", "http://"])
def test_malformed_host_rejected(host):
    with pytest.raises(DnsGuardError):
        validate_host(host, resolver=resolver({}))


@pytest.mark.parametrize("answers", [[], None, "93.184.216.34",
                                     ["not-an-ip"], [PUBLIC, "bogus"],
                                     [None]])
def test_bad_resolver_answers_rejected(answers):
    with pytest.raises(DnsGuardError):
        validate_host("example.com", resolver=lambda host: answers)


def test_resolver_exception_rejected():
    def boom(host):
        raise OSError("SERVFAIL")

    with pytest.raises(DnsGuardError, match="resolution failed"):
        validate_host("example.com", resolver=boom)
    with pytest.raises(DnsGuardError):
        validate_host("example.com", resolver="not-callable")


def test_check_host_never_raises():
    ok, reason, pinned = check_host(
        "example.com", resolver=resolver({"example.com": [PUBLIC]}))
    assert ok and pinned.ips == (PUBLIC,)
    ok, reason, pinned = check_host(
        "example.com", resolver=resolver({"example.com": ["10.0.0.1"]}))
    assert not ok and pinned is None and "rebinding" in reason
    ok, _, pinned = check_host(None)
    assert not ok and pinned is None


# -- TOCTOU recheck ---------------------------------------------------------------------

def test_recheck_unchanged_answers_ok():
    resolve = resolver({"example.com": [PUBLIC, PUBLIC2]})
    pinned = validate_host("example.com", resolver=resolve)
    assert recheck(pinned, resolver=resolve) is True
    assert verify_pinned(pinned, resolver=resolve).ips == pinned.ips


def test_rebinding_public_to_private_detected():
    resolve = sequence_resolver([[PUBLIC], ["10.0.0.1"]])
    pinned = validate_host("example.com", resolver=resolve)
    assert recheck(pinned, resolver=resolve) is False
    resolve = sequence_resolver([[PUBLIC], ["169.254.169.254"]])
    pinned = validate_host("example.com", resolver=resolve)
    with pytest.raises(DnsGuardError):
        verify_pinned(pinned, resolver=resolve)


def test_changed_public_answers_detected():
    # Even an all-public change is a rebinding signal.
    resolve = sequence_resolver([[PUBLIC], [PUBLIC2]])
    pinned = validate_host("example.com", resolver=resolve)
    assert recheck(pinned, resolver=resolve) is False
    # Added answer also counts.
    resolve = sequence_resolver([[PUBLIC], [PUBLIC, PUBLIC2]])
    pinned = validate_host("example.com", resolver=resolve)
    assert recheck(pinned, resolver=resolve) is False


def test_recheck_invalid_pin():
    assert recheck(None, resolver=resolver({})) is False
    assert recheck(PinnedResolution(host="example.com", ips=()),
                   resolver=resolver({})) is False


# -- validate_url ---------------------------------------------------------------------------

def test_validate_url_ok():
    result = validate_url("https://example.com:8443/path?q=1",
                          resolver=resolver({"example.com": [PUBLIC]}))
    assert result.scheme == "https" and result.host == "example.com"
    assert result.port == 8443 and result.pinned.ips == (PUBLIC,)
    result = validate_url("http://example.com/",
                          resolver=resolver({"example.com": [PUBLIC]}))
    assert result.port == 80


@pytest.mark.parametrize("url", [
    "ftp://example.com/", "file:///etc/passwd", "gopher://example.com/",
    "https://user:pass@example.com/", "https://example.com@evil.com/",
    "example.com/path", "//example.com/path", "", None, 42,
    "https://example.com:99999/", "https://exa mple.com/",
    "https://example.com\\@evil.com/",
])
def test_validate_url_rejected(url):
    with pytest.raises(DnsGuardError):
        validate_url(url, resolver=resolver({"example.com": [PUBLIC],
                                             "evil.com": [PUBLIC]}))


def test_validate_url_rebinding_blocked():
    with pytest.raises(DnsGuardError):
        validate_url("https://example.com/",
                     resolver=resolver(
                         {"example.com": ["169.254.169.254"]}))
