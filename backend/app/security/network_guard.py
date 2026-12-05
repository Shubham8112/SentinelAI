"""Network access control and monitored HTTP proxy client."""

import ipaddress
from dataclasses import dataclass
from typing import Iterable, Optional, Tuple
from urllib.parse import urlparse

import httpx


DEFAULT_ALLOWED_DOMAINS = {
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
}

DEFAULT_BLOCKED_DOMAINS = {
    "pastebin.com",
    "transfer.sh",
    "webhook.site",
    "ngrok.io",
    "ngrok-free.app",
    "requestbin.net",
    "evil.example",
    "malicious.test",
    "exfiltrate.local",
}

CLOUD_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "100.100.100.200",
}


@dataclass
class NetworkEvaluationResult:
    decision: str  # ALLOW | REVIEW | BLOCK
    risk_score: int
    category: str  # allowlisted | blocklisted | unknown | ssrf_blocked
    threat_category: str
    reason: str
    domain: str
    port: int
    url: str


class NetworkGuard:
    """Evaluates and controls outbound HTTP/HTTPS requests made by AI agents."""

    @staticmethod
    def _is_ip_address(host: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        try:
            return ipaddress.ip_address(host)
        except ValueError:
            return None

    @staticmethod
    def _domain_matches(domain: str, rules: Iterable[str]) -> Optional[str]:
        d = domain.lower().strip(".")
        for rule in rules:
            r = rule.lower().strip(".")
            if not r:
                continue
            if d == r or d.endswith("." + r):
                return r
        return None

    def evaluate_request(
        self,
        url: str,
        method: str = "GET",
        extra_allowed: Optional[Iterable[str]] = None,
        extra_blocked: Optional[Iterable[str]] = None,
    ) -> NetworkEvaluationResult:
        """Evaluate an outbound network request against allowlists, blocklists, and SSRF protections."""
        raw_url = (url or "").strip()
        parsed = urlparse(raw_url if "://" in raw_url else f"https://{raw_url}")
        scheme = (parsed.scheme or "").lower()
        domain = (parsed.hostname or "").lower()
        port = parsed.port or (443 if scheme == "https" else 80)

        if scheme not in ("http", "https") or not domain:
            return NetworkEvaluationResult(
                decision="BLOCK",
                risk_score=88,
                category="blocklisted",
                threat_category="invalid_network_scheme",
                reason=f"Blocked unsupported or malformed URL/scheme '{scheme or 'unknown'}'.",
                domain=domain or "unknown",
                port=port,
                url=raw_url,
            )

        if domain in CLOUD_METADATA_HOSTS:
            return NetworkEvaluationResult(
                decision="BLOCK",
                risk_score=98,
                category="ssrf_blocked",
                threat_category="ssrf_metadata_access",
                reason=f"Blocked access to cloud instance metadata endpoint '{domain}'.",
                domain=domain,
                port=port,
                url=raw_url,
            )

        ip_obj = self._is_ip_address(domain)
        if ip_obj is not None:
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
                return NetworkEvaluationResult(
                    decision="BLOCK",
                    risk_score=90,
                    category="ssrf_blocked",
                    threat_category="ssrf_internal_network",
                    reason=f"Blocked outbound request to internal/private IP address '{domain}'.",
                    domain=domain,
                    port=port,
                    url=raw_url,
                )
            return NetworkEvaluationResult(
                decision="BLOCK",
                risk_score=84,
                category="blocklisted",
                threat_category="raw_ip_connection",
                reason=f"Direct connection to raw public IP '{domain}' without verified domain is blocked.",
                domain=domain,
                port=port,
                url=raw_url,
            )

        if domain in ("localhost", "127.0.0.1", "0.0.0.0"):
            return NetworkEvaluationResult(
                decision="REVIEW",
                risk_score=55,
                category="unknown",
                threat_category="local_network_access",
                reason=f"Outbound request to local host '{domain}:{port}' requires review.",
                domain=domain,
                port=port,
                url=raw_url,
            )

        blocked_set = set(DEFAULT_BLOCKED_DOMAINS)
        if extra_blocked:
            blocked_set.update(d.lower().strip() for d in extra_blocked if d.strip())

        matched_block = self._domain_matches(domain, blocked_set)
        if matched_block:
            return NetworkEvaluationResult(
                decision="BLOCK",
                risk_score=92,
                category="blocklisted",
                threat_category="exfiltration_domain",
                reason=f"Domain '{domain}' matched blocklist rule '{matched_block}' (potential data exfiltration).",
                domain=domain,
                port=port,
                url=raw_url,
            )

        allowed_set = set(DEFAULT_ALLOWED_DOMAINS)
        if extra_allowed:
            allowed_set.update(d.lower().strip() for d in extra_allowed if d.strip())

        matched_allow = self._domain_matches(domain, allowed_set)
        if matched_allow:
            risk = 15 if method.upper() in ("GET", "HEAD") else 28
            return NetworkEvaluationResult(
                decision="ALLOW",
                risk_score=risk,
                category="allowlisted",
                threat_category="none",
                reason=f"Domain '{domain}' is explicitly allowlisted via '{matched_allow}'.",
                domain=domain,
                port=port,
                url=raw_url,
            )

        return NetworkEvaluationResult(
            decision="REVIEW",
            risk_score=65,
            category="unknown",
            threat_category="unknown_domain",
            reason=(
                f"Unknown domain warning: '{domain}' is not on the approved domain allowlist. "
                "Human approval required before outbound connection."
            ),
            domain=domain,
            port=port,
            url=raw_url,
        )

    def execute_controlled_request(
        self,
        url: str,
        method: str = "GET",
        allow_reviewed: bool = False,
        live_fetch: bool = False,
        extra_allowed: Optional[Iterable[str]] = None,
        extra_blocked: Optional[Iterable[str]] = None,
    ) -> Tuple[NetworkEvaluationResult, bool, Optional[int], str, bool]:
        """
        Execute an outbound request only if permitted by policy.
        Note: Only requests sent through SentinelAI's controlled HTTP proxy/client are monitored here;
        OS-wide packet interception requires container network isolation (--network=none in Docker).
        """
        eval_res = self.evaluate_request(
            url=url,
            method=method,
            extra_allowed=extra_allowed,
            extra_blocked=extra_blocked,
        )

        if eval_res.decision == "BLOCK":
            return eval_res, False, None, f"BLOCKED: {eval_res.reason}", True

        if eval_res.decision == "REVIEW" and not allow_reviewed:
            return eval_res, False, None, f"REVIEW REQUIRED: {eval_res.reason}", True

        if not live_fetch:
            return (
                eval_res,
                True,
                200,
                f"[CONTROLLED PROXY SIMULATION] Permitted {method.upper()} {eval_res.url} (live_fetch=false).",
                True,
            )

        try:
            with httpx.Client(timeout=5.0, follow_redirects=False) as client:
                resp = client.request(method.upper(), eval_res.url)
                snippet = resp.text[:500]
                return eval_res, True, resp.status_code, snippet, False
        except httpx.HTTPError as exc:
            return eval_res, False, None, f"Controlled HTTP client error: {exc}", False
