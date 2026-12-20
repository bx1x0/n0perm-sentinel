"""All SENTINEL tool adapters, aggregated for the registry."""
from sentinel.adapters.builtin_crypto import CRYPTO_ADAPTER_CLASSES as _BUILTIN_CRYPTO
from sentinel.adapters.builtin_dns import DNS_ADAPTER_CLASSES as _BUILTIN_DNS
from sentinel.adapters.builtin_dns_email import DNS_EMAIL_ADAPTER_CLASSES as _BUILTIN_DNS_EMAIL
from sentinel.adapters.builtin_protocols import PROTOCOL_ADAPTER_CLASSES as _BUILTIN_PROTOCOLS
from sentinel.adapters.builtin_network import NETWORK_ADAPTER_CLASSES as _BUILTIN_NETWORK
from sentinel.adapters.builtin_web import WEB_ADAPTER_CLASSES as _BUILTIN_WEB
from sentinel.adapters.builtin_web_hardening import WEB_HARDENING_ADAPTER_CLASSES as _BUILTIN_WEB_HARDENING
from sentinel.adapters.external_api import API_ADAPTER_CLASSES as _EXT_API
from sentinel.adapters.external_binary import BINARY_ADAPTER_CLASSES as _EXT_BINARY
from sentinel.adapters.external_cloud import CLOUD_ADAPTER_CLASSES as _EXT_CLOUD
from sentinel.adapters.external_cloud_native import CLOUD_NATIVE_ADAPTER_CLASSES as _EXT_CLOUD_NATIVE
from sentinel.adapters.external_db import DB_ADAPTER_CLASSES as _EXT_DB
from sentinel.adapters.external_forensics import FORENSICS_ADAPTER_CLASSES as _EXT_FORENSICS
from sentinel.adapters.external_mobile import MOBILE_ADAPTER_CLASSES as _EXT_MOBILE
from sentinel.adapters.external_network import NETWORK_ADAPTER_CLASSES as _EXT_NETWORK
from sentinel.adapters.external_osint import OSINT_ADAPTER_CLASSES as _EXT_OSINT
from sentinel.adapters.external_osint_identity import OSINT_IDENTITY_ADAPTER_CLASSES as _EXT_OSINT_IDENTITY
from sentinel.adapters.external_password import PASSWORD_ADAPTER_CLASSES as _EXT_PASSWORD
from sentinel.adapters.external_password_auth import PASSWORD_AUTH_ADAPTER_CLASSES as _EXT_PASSWORD_AUTH
from sentinel.adapters.external_stego import STEGO_ADAPTER_CLASSES as _EXT_STEGO
from sentinel.adapters.external_web import WEB_ADAPTER_CLASSES as _EXT_WEB
from sentinel.adapters.external_sast import SAST_ADAPTER_CLASSES as _EXT_SAST
from sentinel.adapters.external_compliance import COMPLIANCE_ADAPTER_CLASSES as _EXT_COMPLIANCE
from sentinel.adapters.external_web_audit import WEB_AUDIT_ADAPTER_CLASSES as _EXT_WEB_AUDIT
from sentinel.adapters.external_ad import AD_ADAPTER_CLASSES as _EXT_AD
from sentinel.adapters.external_wireless import WIRELESS_ADAPTER_CLASSES as _EXT_WIRELESS
from sentinel.adapters.external_network_capture import NETWORK_CAPTURE_ADAPTER_CLASSES as _EXT_NETWORK_CAPTURE

ALL_ADAPTER_CLASSES = (
    list(_BUILTIN_DNS) + list(_BUILTIN_DNS_EMAIL) + list(_BUILTIN_WEB)
    + list(_BUILTIN_WEB_HARDENING) + list(_BUILTIN_CRYPTO)
    + list(_BUILTIN_NETWORK) + list(_BUILTIN_PROTOCOLS)
    + list(_EXT_NETWORK) + list(_EXT_WEB) + list(_EXT_API)
    + list(_EXT_CLOUD) + list(_EXT_CLOUD_NATIVE) + list(_EXT_DB)
    + list(_EXT_BINARY) + list(_EXT_FORENSICS) + list(_EXT_MOBILE)
    + list(_EXT_STEGO) + list(_EXT_OSINT) + list(_EXT_OSINT_IDENTITY)
    + list(_EXT_PASSWORD) + list(_EXT_PASSWORD_AUTH)
    + list(_EXT_SAST) + list(_EXT_COMPLIANCE) + list(_EXT_WEB_AUDIT)
    + list(_EXT_AD) + list(_EXT_WIRELESS) + list(_EXT_NETWORK_CAPTURE)
)

__all__ = ["ALL_ADAPTER_CLASSES"]
