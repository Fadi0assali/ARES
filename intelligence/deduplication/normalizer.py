"""Conservative canonicalization and stable asset fingerprints."""
from __future__ import annotations
import hashlib, ipaddress
from urllib.parse import urlsplit, urlunsplit

def normalize_asset(kind: str, value: str) -> str:
    value = value.strip()
    if kind in {"domain", "subdomain"}:
        return value.rstrip(".").encode("idna").decode("ascii").lower()
    if kind == "ip":
        return str(ipaddress.ip_address(value))
    if kind == "url":
        parts = urlsplit(value)
        if not parts.scheme or not parts.hostname:
            raise ValueError(f"invalid URL: {value!r}")
        scheme = parts.scheme.lower()
        host = parts.hostname.encode("idna").decode("ascii").lower()
        port = parts.port
        netloc = f"{host}:{port}" if port and not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)) else host
        path = parts.path or "/"
        return urlunsplit((scheme, netloc, path, parts.query, ""))
    return value

def asset_fingerprint(kind: str, value: str) -> str:
    canonical = f"{kind}:{normalize_asset(kind, value)}"
    return hashlib.sha256(canonical.encode()).hexdigest()
