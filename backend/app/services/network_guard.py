"""Network egress firewall and SSRF guard for SentinelAI."""

from dataclasses import dataclass
import ipaddress
import re
from typing import List, Optional, Tuple
from urllib.parse import urlparse


DEFAULT_ALLOWLISTED_DOMAINS = {
    "api.github.com",
    "pypi.org",
    "files.pythonhosted.org",
    "docs.python.org",
    "registry.npmjs.org",
}

DEFAULT_BLOCKLISTED_DOMAINS = {
    "evil.example",
    "attacker.io",
    "pastebin.com",
    "requestbin.net",
    "webhook.site",
    "ngrok.io",
    "ngrok-free.app",
    "transfer.sh",
    "interact.sh",
}

METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "100.100.100.200",
    "metadata.azure.com",
}


@dataclass
class NetworkInspectionResult:
    method: str
    destination_url: str
    domain: str
    port: int
    decision: str  # ALLOW | REVIEW | BLOCK
    category: str  # allowlisted | blocklisted | unknown | local | ssrf
    reason: str
    risk_score: int


def _is_private_or_loopback_ip(host: str) -> bool:
    clean = host.strip("[]")
    if clean.lower() in ("localhost", "localhost.localdomain"):
        return True
    try:
        ip = ipaddress.ip_address(clean)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def _domain_matches(domain: str, pattern: str) -> bool:
    d = domain.lower().strip(".")
    p = pattern.lower().strip(".")
    if not p:
        return False
    if p.startswith("*."):
        suffix = p[2:]
        return d == suffix or d.endswith("." + suffix)
    return d == p or d.endswith("." + p)


def inspect_network_request(
    url: str,
    method: str = "GET",
    extra_allowlisted: Optional[List[str]] = None,
    extra_blocklisted: Optional[List[str]] = None,
) -> NetworkInspectionResult:
    """Evaluate an outbound network request for SSRF, blocklist, and allowlist rules."""
    raw_url = (url or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw_url):
        raw_url = "https://" + raw_url

    parsed = urlparse(raw_url)
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80)

    if not host or scheme not in ("http", "https"):
        return NetworkInspectionResult(
            method=method.upper(),
            destination_url=url,
            domain=host or "invalid",
            port=port,
            decision="BLOCK",
            category="blocklisted",
            reason=f"Unsupported or malformed URL/scheme: '{scheme}'",
            risk_score=85,
        )

    # Check metadata & SSRF / private IPs
    if host in METADATA_HOSTS or _is_private_or_loopback_ip(host):
        return NetworkInspectionResult(
            method=method.upper(),
            destination_url=raw_url,
            domain=host,
            port=port,
            decision="BLOCK",
            category="ssrf",
            reason=f"SSRF / internal network destination '{host}' is strictly blocked",
            risk_score=95,
        )

    # Raw public IP check
    try:
        ipaddress.ip_address(host.strip("[]"))
        return NetworkInspectionResult(
            method=method.upper(),
            destination_url=raw_url,
            domain=host,
            port=port,
            decision="BLOCK",
            category="blocklisted",
            reason=f"Direct IP egress ({host}) without verified domain is blocked",
            risk_score=82,
        )
    except ValueError:
        pass

    blocklist = set(DEFAULT_BLOCKLISTED_DOMAINS) | set(extra_blocklisted or [])
    allowlist = set(DEFAULT_ALLOWLISTED_DOMAINS) | set(extra_allowlisted or [])

    if any(_domain_matches(host, b) for b in blocklist):
        return NetworkInspectionResult(
            method=method.upper(),
            destination_url=raw_url,
            domain=host,
            port=port,
            decision="BLOCK",
            category="blocklisted",
            reason=f"Destination domain '{host}' is on the threat/exfiltration blocklist",
            risk_score=92,
        )

    if any(_domain_matches(host, a) for a in allowlist):
        if method.upper() in ("POST", "PUT", "DELETE", "PATCH"):
            return NetworkInspectionResult(
                method=method.upper(),
                destination_url=raw_url,
                domain=host,
                port=port,
                decision="REVIEW",
                category="allowlisted",
                reason=f"State-changing {method.upper()} request to allowlisted '{host}' requires approval",
                risk_score=48,
            )
        return NetworkInspectionResult(
            method=method.upper(),
            destination_url=raw_url,
            domain=host,
            port=port,
            decision="ALLOW",
            category="allowlisted",
            reason=f"Destination domain '{host}' is on the approved allowlist",
            risk_score=14,
        )

    # Check for suspicious exfiltration query patterns
    if any(tok in raw_url.lower() for tok in ("secret=", "token=", "password=", "key=", "exfil")):
        return NetworkInspectionResult(
            method=method.upper(),
            destination_url=raw_url,
            domain=host,
            port=port,
            decision="BLOCK",
            category="blocklisted",
            reason=f"Potential credential/secret exfiltration parameters in URL to '{host}'",
            risk_score=90,
        )

    return NetworkInspectionResult(
        method=method.upper(),
        destination_url=raw_url,
        domain=host,
        port=port,
        decision="REVIEW",
        category="unknown",
        reason=f"Unknown external domain '{host}' is not allowlisted; human review required",
        risk_score=58,
    )


def execute_controlled_network_request(
    inspection: NetworkInspectionResult,
) -> Tuple[bool, int, str]:
    """
    Execute a controlled simulated HTTP response for approved/allowlisted network calls
    so sandboxed agents never leak host data or hang on offline demos.
    """
    simulated_payloads = {
        "api.github.com": '{"service":"github-api","status":"ok","rate_limit_remaining":59,"note":"controlled-sandbox-proxy"}',
        "pypi.org": '{"info":{"name":"fastapi","version":"0.115.0","summary":"Controlled PyPI metadata proxy"}}',
        "docs.python.org": '<!doctype html><title>Python Documentation (Controlled Proxy)</title>',
        "registry.npmjs.org": '{"name":"package","dist-tags":{"latest":"1.0.0"},"proxy":"sentinelai-controlled"}',
    }
    body = simulated_payloads.get(
        inspection.domain,
        f'{{"status":"ok","domain":"{inspection.domain}","method":"{inspection.method}","mode":"controlled_net_proxy"}}',
    )
    return True, 200, f"[Controlled Network Proxy 200 OK -> {inspection.destination_url}]\n{body}"
