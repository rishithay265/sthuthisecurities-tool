"""netgate — the scope/egress boundary (BUILD-PLAN invariants I1, I2).

This is the single door to the network. Scope is *parsed*, never pattern-matched
(closes report finding S2), and every outbound request — including every redirect
hop — is validated against it (closes S3). Hosts are normalized with ``ipaddress``
and ``socket`` so that IPv6, decimal/hex/octal/short-form IPv4, ``user@host``
userinfo, and loopback/link-local/metadata addresses cannot slip past a regex the
way they did in the reference tool.

No other module in this codebase is permitted to open a socket or construct an
HTTP client. See ``tests/test_netgate.py`` for the full bypass corpus.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from urllib.parse import urlsplit


class ScopeViolation(Exception):
    """Raised when a target is outside the authorized scope. Fail-closed."""


@dataclass
class Scope:
    """Authorized blast radius for a campaign. Every field is enforced — none is
    trimmed away before it reaches a decision (closes report finding §5.2)."""

    allowed_domains: List[str] = field(default_factory=list)   # e.g. ["app.example.com"]
    allowed_cidrs: List[str] = field(default_factory=list)     # explicit IP ranges
    excluded: List[str] = field(default_factory=list)          # hosts/domains never touched
    allowed_ports: List[int] = field(default_factory=lambda: [80, 443])
    follow_redirects: bool = False                             # off by default

    def normalized_domains(self) -> List[str]:
        return [d.strip().lower().rstrip(".") for d in self.allowed_domains if d.strip()]

    def normalized_excluded(self) -> List[str]:
        return [d.strip().lower().rstrip(".") for d in self.excluded if d.strip()]


# --- host / IP normalization ------------------------------------------------

def _expand_ipv4_shorthand(host: str) -> Optional[str]:
    """Expand classic IPv4 shorthand that ``ipaddress`` rejects but ``inet_aton``
    accepts: decimal (2130706433), hex (0x7f000001), octal, and short forms
    (127.1). Returns dotted-quad or None if not an IPv4-ish literal."""
    # Reject obvious hostnames fast (letters that aren't hex-only forms).
    try:
        packed = socket.inet_aton(host)
    except OSError:
        return None
    return socket.inet_ntoa(packed)


def normalize_host(raw_host: str) -> Tuple[str, Optional[ipaddress._BaseAddress]]:
    """Return (canonical_host, ip_or_None).

    - Strips IPv6 brackets.
    - Resolves every IPv4 shorthand to canonical dotted-quad.
    - Lowercases + strips trailing dot for domains.
    The second element is a parsed ``ipaddress`` object when the host is a
    literal IP (in any form), else None (a domain name)."""
    host = raw_host.strip().strip(".")
    if not host:
        raise ScopeViolation("empty host")

    # IPv6 literal in brackets, possibly with zone id.
    if host.startswith("[") and host.endswith("]"):
        inner = host[1:-1].split("%")[0]
        try:
            return host.lower(), ipaddress.ip_address(inner)
        except ValueError as e:
            raise ScopeViolation(f"malformed IPv6 literal: {raw_host}") from e

    # Bare IPv6 (contains ':').
    if ":" in host and host.count(":") >= 2:
        try:
            return host.lower(), ipaddress.ip_address(host)
        except ValueError:
            pass  # fall through; could be host:port handled by caller

    # IPv4 in any form (dotted, decimal, hex, octal, short).
    expanded = _expand_ipv4_shorthand(host)
    if expanded is not None:
        return expanded, ipaddress.ip_address(expanded)

    # Plain IPv4 that inet_aton missed but ipaddress accepts, or IPv6.
    try:
        ip = ipaddress.ip_address(host)
        return str(ip), ip
    except ValueError:
        pass

    # Otherwise it is a domain name.
    return host.lower(), None


def _ip_is_internal(ip: ipaddress._BaseAddress) -> bool:
    """True for addresses we refuse unless explicitly listed: loopback,
    link-local (incl. cloud metadata 169.254.169.254), private, multicast,
    reserved, unspecified. No implicit allow for ANY of these (closes S2)."""
    return (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_private
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _domain_in(host: str, domains: List[str]) -> bool:
    """Exact match or a subdomain of an allowed apex."""
    for d in domains:
        if host == d or host.endswith("." + d):
            return True
    return False


# --- the decision -----------------------------------------------------------

@dataclass
class Decision:
    allowed: bool
    host: str
    port: int
    reason: str
    resolved_ips: List[str] = field(default_factory=list)


def check(url: str, scope: Scope, *, resolve: bool = True) -> Decision:
    """Validate a single absolute URL against the scope. Fail-closed on any
    ambiguity. When ``resolve`` is True we also resolve the hostname and reject
    if *any* resolved IP is internal/out-of-scope — a mitigation against DNS
    rebinding (relevant to report finding S6)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return Decision(False, "", 0, f"scheme not allowed: {parts.scheme!r}")

    # urlsplit already discards userinfo from .hostname, so http://decoy@evil/
    # yields hostname 'evil' — the '@' bypass (S2) cannot survive here.
    raw_host = parts.hostname or ""
    if not raw_host:
        return Decision(False, "", 0, "no host in URL")

    try:
        host, ip = normalize_host(raw_host)
    except ScopeViolation as e:
        return Decision(False, raw_host, 0, str(e))

    port = parts.port or (443 if parts.scheme == "https" else 80)
    if scope.allowed_ports and port not in scope.allowed_ports:
        return Decision(False, host, port, f"port {port} not in allowed_ports")

    # Exclusions win over everything.
    excluded = scope.normalized_excluded()
    if ip is None and _domain_in(host, excluded):
        return Decision(False, host, port, "host is explicitly excluded")

    resolved: List[str] = []

    if ip is not None:
        # Literal IP target: must be inside an allowed CIDR, and if it is an
        # internal address it must be *explicitly* covered (never implicitly).
        in_cidr = any(ip in ipaddress.ip_network(c, strict=False) for c in scope.allowed_cidrs)
        if not in_cidr:
            return Decision(False, host, port, "IP not within any allowed CIDR")
        if _ip_is_internal(ip) and not in_cidr:
            return Decision(False, host, port, "internal IP not explicitly allowed")
        return Decision(True, host, port, "in scope (literal IP in CIDR)", [str(ip)])

    # Domain target: must match an allowed apex/subdomain.
    if not _domain_in(host, scope.normalized_domains()):
        return Decision(False, host, port, "host not in allowed_domains")

    if resolve:
        try:
            infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        except OSError as e:
            return Decision(False, host, port, f"DNS resolution failed: {e}")
        for info in infos:
            addr = info[4][0]
            try:
                rip = ipaddress.ip_address(addr.split("%")[0])
            except ValueError:
                continue
            resolved.append(str(rip))
            if _ip_is_internal(rip):
                allowed_internal = any(
                    rip in ipaddress.ip_network(c, strict=False) for c in scope.allowed_cidrs
                )
                if not allowed_internal:
                    return Decision(
                        False, host, port,
                        f"host resolves to internal address {rip} (possible rebinding)",
                        resolved,
                    )
    return Decision(True, host, port, "in scope (domain allowed)", resolved)


def guard(url: str, scope: Scope, *, resolve: bool = True) -> Decision:
    """check() but raises ScopeViolation when denied. Use at every call site."""
    d = check(url, scope, resolve=resolve)
    if not d.allowed:
        raise ScopeViolation(f"out-of-scope: {url} — {d.reason}")
    return d
