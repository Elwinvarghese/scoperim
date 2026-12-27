"""Strict authorization boundary for all discovery and active probing.

Nothing may be probed unless it is explicitly covered by ``scope.txt`` and is
not matched by ``exclude.txt``. This module is deliberately dependency-free
(stdlib only) so it can be unit-tested and reviewed in isolation.

Design rules
------------
* Domain allowlist entries are *root domains*: ``example.com`` authorizes
  ``example.com`` and ``a.b.example.com`` but NOT ``notexample.com``.
* IP/CIDR allowlist entries are parsed with :mod:`ipaddress` and canonicalized.
* Blocklist (``exclude.txt``) always wins over the allowlist.
* DNS resolution results are checked twice: at discovery time and again
  immediately before masscan/nmap/httpx are invoked (defense in depth).
* Any malformed, out-of-scope, or third-party target is dropped and logged.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional, Sequence, Tuple, Union

logger = logging.getLogger("easm.scope")

# RFC 1035/1123 hostname: 1-63 char labels, no leading/trailing hyphen, at
# least two labels, max 253 chars total. TLD may be punycode (xn--...).
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMAIN_RE = re.compile(rf"^(?=.{{1,253}}$)(?:{_LABEL}\.)+{_LABEL}$")

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
DropCallback = Callable[[str, str, str], None]  # (event, target, reason)


class ScopeError(Exception):
    """Raised when authorization data is missing, empty, or unusable."""


@dataclass(frozen=True)
class ScopeDecision:
    """Result of checking a single domain or IP address."""

    target: str
    allowed: bool
    reason: str
    matched_allow: Optional[str] = None
    matched_deny: Optional[str] = None


@dataclass(frozen=True)
class HostValidation:
    """Result of validating a discovered hostname together with its IPs."""

    host: str
    allowed: bool
    allowed_ips: Tuple[str, ...] = ()
    dropped_ips: Tuple[Tuple[str, str], ...] = ()  # (ip, reason)
    reason: str = ""


@dataclass
class ScopeSummary:
    """Canonical, printable view of the loaded authorization boundaries."""

    domains: Tuple[str, ...] = ()
    networks: Tuple[str, ...] = ()
    excluded_domains: Tuple[str, ...] = ()
    excluded_networks: Tuple[str, ...] = ()
    ignored_lines: Tuple[str, ...] = field(default_factory=tuple)


def normalize_domain(value: str) -> Optional[str]:
    """Return a canonical lowercase FQDN, or ``None`` if malformed.

    Rejects wildcards, URLs, host:port strings, IP literals, and invalid DNS
    labels. Trailing dots are tolerated and stripped.
    """
    candidate = value.strip().rstrip(".").lower()
    if not candidate:
        return None
    if any(ch in candidate for ch in ("://", "/", "\\", ":", "@", "*", " ", "\t", "_")):
        return None
    # IP literals must be handled by the ipaddress check, not as domains.
    try:
        ipaddress.ip_address(candidate)
        return None
    except ValueError:
        pass
    if not _DOMAIN_RE.match(candidate):
        return None
    # An all-numeric final label is not a valid TLD (e.g. "1.2.3.4").
    if candidate.rsplit(".", 1)[-1].isdigit():
        return None
    return candidate


def parse_ip_network(value: str) -> Optional[IPNetwork]:
    """Parse an IPv4/IPv6 address or CIDR block into a canonical network."""
    candidate = value.strip()
    if not candidate or any(ch in candidate for ch in (" ", "\t", "%")):
        return None
    try:
        # strict=False canonicalizes host bits (e.g. 10.0.0.5/24 -> 10.0.0.0/24).
        return ipaddress.ip_network(candidate, strict=False)
    except ValueError:
        return None


def parse_ip_address(value: str) -> Optional[IPAddress]:
    """Parse a bare IPv4/IPv6 address (no CIDR, no zone ID, no port)."""
    candidate = value.strip().strip("[]")
    if not candidate or any(ch in candidate for ch in (" ", "\t", "/", "%")):
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _suffix_matches(host: str, root: str) -> bool:
    """Exact or strict DNS-suffix match (never substring match)."""
    return host == root or host.endswith("." + root)


def _read_entries(path: Path, *, required: bool, label: str) -> list[str]:
    if not path.is_file():
        if required:
            raise ScopeError(
                f"Missing {label} allowlist: {path}. Create it with explicitly "
                "authorized root domains and IP/CIDR blocks before scanning."
            )
        return []
    try:
        raw_lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ScopeError(f"Unable to read {label} file {path}: {exc}") from exc

    entries: list[str] = []
    for line_no, line in enumerate(raw_lines, 1):
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned:
            continue
        if len(cleaned) > 255:
            logger.warning("%s:%d ignored: entry too long", path, line_no)
            continue
        entries.append(cleaned)
    return entries


class ScopeManager:
    """Enforces the explicit allowlist/blocklist authorization boundary."""

    def __init__(
        self,
        scope_file: Union[str, Path],
        exclude_file: Optional[Union[str, Path]] = None,
        *,
        require_ip_in_scope_for_domains: bool = True,
        max_scope_ips: int = 4096,
        on_drop: Optional[DropCallback] = None,
    ) -> None:
        self.scope_file = Path(scope_file)
        self.exclude_file = Path(exclude_file) if exclude_file else None
        self.require_ip_in_scope_for_domains = require_ip_in_scope_for_domains
        self.max_scope_ips = max_scope_ips
        self.on_drop = on_drop

        self.allowed_domains: set[str] = set()
        self.allowed_networks: list[IPNetwork] = []
        self.excluded_domains: set[str] = set()
        self.excluded_networks: list[IPNetwork] = []
        self._ignored: list[str] = []

        self._load()
        if not self.allowed_domains and not self.allowed_networks:
            raise ScopeError(
                f"{self.scope_file} contains no valid authorized domains or IP/CIDR blocks."
            )

    # ------------------------------------------------------------------ loading

    def _load(self) -> None:
        for raw in _read_entries(self.scope_file, required=True, label="scope"):
            domain = normalize_domain(raw)
            network = parse_ip_network(raw) if domain is None else None
            if domain:
                self.allowed_domains.add(domain)
            elif network:
                self.allowed_networks.append(network)
            else:
                self._ignored.append(raw)
                logger.warning("scope:%s ignored malformed allowlist entry %r", self.scope_file, raw)

        if self.exclude_file:
            for raw in _read_entries(self.exclude_file, required=False, label="exclude"):
                domain = normalize_domain(raw)
                network = parse_ip_network(raw) if domain is None else None
                if domain:
                    self.excluded_domains.add(domain)
                elif network:
                    self.excluded_networks.append(network)
                else:
                    self._ignored.append(raw)
                    logger.warning(
                        "exclude:%s ignored malformed blocklist entry %r", self.exclude_file, raw
                    )

        # Collapse overlapping/duplicate networks for clean reporting.
        self.allowed_networks = list(_collapse_networks(self.allowed_networks))
        self.excluded_networks = list(_collapse_networks(self.excluded_networks))
        logger.info(
            "Scope loaded: %d root domains, %d IP networks, %d excluded domains, "
            "%d excluded networks",
            len(self.allowed_domains),
            len(self.allowed_networks),
            len(self.excluded_domains),
            len(self.excluded_networks),
        )

    def summary(self) -> ScopeSummary:
        return ScopeSummary(
            domains=tuple(sorted(self.allowed_domains)),
            networks=tuple(str(n) for n in self.allowed_networks),
            excluded_domains=tuple(sorted(self.excluded_domains)),
            excluded_networks=tuple(str(n) for n in self.excluded_networks),
            ignored_lines=tuple(self._ignored),
        )

    # --------------------------------------------------------------- core checks

    def _first_excluded_domain(self, domain: str) -> Optional[str]:
        # Most specific exclusion wins for readability of the reason string.
        for root in sorted(self.excluded_domains, key=len, reverse=True):
            if _suffix_matches(domain, root):
                return root
        return None

    def _first_allowed_domain(self, domain: str) -> Optional[str]:
        for root in sorted(self.allowed_domains, key=len, reverse=True):
            if _suffix_matches(domain, root):
                return root
        return None

    def _first_excluded_network(self, ip: IPAddress) -> Optional[IPNetwork]:
        for net in self.excluded_networks:
            if ip in net:
                return net
        return None

    def _first_allowed_network(self, ip: IPAddress) -> Optional[IPNetwork]:
        for net in self.allowed_networks:
            if ip in net:
                return net
        return None

    def _drop(self, event: str, target: str, reason: str) -> None:
        logger.warning("SCOPE DROP [%s] target=%s reason=%s", event, target, reason)
        if self.on_drop:
            self.on_drop(event, target, reason)

    def check_domain(self, name: str) -> ScopeDecision:
        """Validate a hostname against domain allowlist/blocklist."""
        domain = normalize_domain(name)
        if domain is None:
            reason = "malformed-domain"
            self._drop("domain", name, reason)
            return ScopeDecision(target=name, allowed=False, reason=reason)

        denied_by = self._first_excluded_domain(domain)
        if denied_by:
            reason = f"excluded-domain:{denied_by}"
            self._drop("domain", domain, reason)
            return ScopeDecision(target=domain, allowed=False, reason=reason, matched_deny=denied_by)

        allowed_by = self._first_allowed_domain(domain)
        if allowed_by:
            return ScopeDecision(
                target=domain, allowed=True, reason=f"authorized-domain:{allowed_by}",
                matched_allow=allowed_by,
            )

        reason = "out-of-scope-domain"
        self._drop("domain", domain, reason)
        return ScopeDecision(target=domain, allowed=False, reason=reason)

    def check_ip(self, address: str, *, hostname: Optional[str] = None) -> ScopeDecision:
        """Validate an IP for active probing.

        When ``hostname`` is supplied and IP networks are configured in the
        allowlist, ``require_ip_in_scope_for_domains`` decides whether the IP
        must also fall inside the authorized IP ranges. Blocklist always wins.
        """
        ip = parse_ip_address(address)
        if ip is None:
            reason = "malformed-ip"
            self._drop("ip", address, reason)
            return ScopeDecision(target=address, allowed=False, reason=reason)

        canonical = str(ip)
        denied_by = self._first_excluded_network(ip)
        if denied_by:
            reason = f"excluded-ip:{denied_by}"
            self._drop("ip", canonical, reason)
            return ScopeDecision(
                target=canonical, allowed=False, reason=reason, matched_deny=str(denied_by)
            )

        allowed_by = self._first_allowed_network(ip)
        if allowed_by:
            return ScopeDecision(
                target=canonical, allowed=True, reason=f"authorized-ip:{allowed_by}",
                matched_allow=str(allowed_by),
            )

        # Authorized domain resolving to an IP outside the listed IP ranges:
        # block it when IP ranges are configured and strict IP checking is on,
        # to avoid probing third-party hosting/CDN IPs. With a domain-only
        # allowlist there is no IP boundary, so domain authorization suffices.
        if hostname and (not self.require_ip_in_scope_for_domains or not self.allowed_networks):
            domain_decision = self.check_domain(hostname)
            if domain_decision.allowed:
                return ScopeDecision(
                    target=canonical, allowed=True,
                    reason=f"authorized-via-domain:{domain_decision.matched_allow}",
                    matched_allow=domain_decision.matched_allow,
                )

        reason = "out-of-scope-ip"
        self._drop("ip", canonical, reason)
        return ScopeDecision(target=canonical, allowed=False, reason=reason)

    def validate_host(self, hostname: str, ips: Sequence[str] = ()) -> HostValidation:
        """Validate a discovered host and all of its resolved IP addresses."""
        domain_decision = self.check_domain(hostname)
        if not domain_decision.allowed:
            return HostValidation(
                host=hostname, allowed=False, reason=domain_decision.reason
            )

        allowed_ips: list[str] = []
        dropped: list[Tuple[str, str]] = []
        seen: set[str] = set()
        for ip in ips:
            if ip in seen:
                continue
            seen.add(ip)
            ip_decision = self.check_ip(ip, hostname=domain_decision.target)
            if ip_decision.allowed:
                allowed_ips.append(ip_decision.target)
            else:
                dropped.append((ip_decision.target, ip_decision.reason))

        if ips and not allowed_ips:
            return HostValidation(
                host=domain_decision.target,
                allowed=False,
                dropped_ips=tuple(dropped),
                reason="no-authorized-resolved-ip",
            )
        return HostValidation(
            host=domain_decision.target,
            allowed=True,
            allowed_ips=tuple(allowed_ips),
            dropped_ips=tuple(dropped),
            reason=domain_decision.reason,
        )

    def validate_active_target(
        self, ip: str, *, hostname: Optional[str] = None
    ) -> ScopeDecision:
        """Final gate immediately before any active probe is sent."""
        domain_host = hostname if hostname and parse_ip_address(hostname) is None else None
        if domain_host:
            domain_decision = self.check_domain(domain_host)
            if not domain_decision.allowed:
                return ScopeDecision(target=ip, allowed=False, reason=domain_decision.reason)
        return self.check_ip(ip, hostname=domain_host)

    def filter_ips(self, ips: Iterable[str]) -> list[str]:
        """Return only authorized, deduplicated IPs for active scanning."""
        out: list[str] = []
        seen: set[str] = set()
        for raw in ips:
            decision = self.check_ip(raw)
            if decision.allowed and decision.target not in seen:
                seen.add(decision.target)
                out.append(decision.target)
        return out

    def excluded_cidr_arguments(self) -> list[str]:
        """CIDRs to pass to masscan --exclude as an extra safety net."""
        return [str(net) for net in self.excluded_networks]

    def dry_run_ips(self) -> list[str]:
        """Expand allowed IP networks (capped) for offline dry-run planning.

        Uses the same allow/block rules as ``check_ip`` without emitting a drop
        event for every excluded individual address in a large CIDR.
        """
        ips: list[str] = []
        for net in self.allowed_networks:
            for addr in net.hosts():
                if len(ips) >= self.max_scope_ips:
                    logger.warning(
                        "IP expansion capped at %d addresses", self.max_scope_ips
                    )
                    return ips
                if self._first_excluded_network(addr) is None \
                        and self._first_allowed_network(addr) is not None:
                    ips.append(str(addr))
        return ips


def _collapse_networks(networks: Iterable[IPNetwork]) -> list[IPNetwork]:
    """Sort and merge duplicate/overlapping networks of the same IP version."""
    result: list[IPNetwork] = []
    for version in (4, 6):
        group = [n for n in networks if n.version == version]
        if group:
            result.extend(ipaddress.collapse_addresses(group))
    return result
