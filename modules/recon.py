"""Phase 1: passive subdomain discovery and authorized DNS resolution.

Only ``subfinder -silent -oJ`` is invoked (passive sources); active DNS brute
forcing or zone transfers are intentionally not performed. Every discovered
hostname and every resolved IP is passed through :class:`ScopeManager` before
it can reach the active scanning phase.
"""

from __future__ import annotations

import json
import logging
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Sequence

from modules.scope import ScopeManager, normalize_domain

logger = logging.getLogger("easm.recon")


class ReconError(Exception):
    """Fatal error during passive discovery or DNS resolution."""


@dataclass
class ReconResult:
    hostnames: list[str] = field(default_factory=list)
    resolved: dict[str, list[str]] = field(default_factory=dict)
    active_ips: list[str] = field(default_factory=list)
    raw_outputs: dict[str, str] = field(default_factory=dict)  # domain -> raw stdout


def plan_subfinder_commands(
    domains: Sequence[str], *, binary: str = "subfinder"
) -> list[list[str]]:
    """Return the exact subfinder commands that live execution would run."""
    return [[binary, "-silent", "-oJ", "-d", domain] for domain in sorted(domains)]


def run_subfinder(
    domains: Sequence[str],
    *,
    binary: str,
    timeout: int,
    scope: ScopeManager,
    audit: Optional[Any] = None,
) -> ReconResult:
    """Invoke ``subfinder -silent -oJ`` per authorized root domain."""
    result = ReconResult()
    seen: set[str] = set()

    for domain in sorted(set(domains)):
        if not scope.check_domain(domain).allowed:
            continue
        argv = [binary, "-silent", "-oJ", "-d", domain]
        if audit:
            audit.log_command("subfinder", argv)
        logger.info("Running passive subfinder for %s", domain)
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            logger.error("subfinder timed out after %ds for %s", timeout, domain)
            if audit:
                audit.log_tool_error("subfinder", f"timeout after {timeout}s for {domain}")
            continue
        except OSError as exc:
            logger.error("Unable to execute subfinder: %s", exc)
            if audit:
                audit.log_tool_error("subfinder", str(exc))
            raise ReconError(f"subfinder execution failed: {exc}") from exc

        result.raw_outputs[domain] = proc.stdout or ""
        if proc.returncode != 0:
            logger.warning(
                "subfinder exited %d for %s: %s",
                proc.returncode, domain, (proc.stderr or "").strip()[:500],
            )
            if audit:
                audit.log_tool_error("subfinder", (proc.stderr or "").strip()[:500], proc.returncode)
            # A single failing source should not abort the whole run.

        for candidate in _parse_subfinder_output(proc.stdout):
            decision = scope.check_domain(candidate)
            if not decision.allowed:
                continue  # already logged by ScopeManager
            canonical = decision.target
            if canonical not in seen:
                seen.add(canonical)
                result.hostnames.append(canonical)

    result.hostnames.sort()
    logger.info("Passive discovery yielded %d authorized hostnames", len(result.hostnames))
    return result


def _parse_subfinder_output(raw: str) -> list[str]:
    """Parse subfinder -oJ output (NDJSON or JSON array) with plain-text fallback."""
    out: list[str] = []
    text = (raw or "").strip()
    if not text:
        return out

    try:
        payload = json.loads(text)
        items = payload if isinstance(payload, list) else [payload]
        for item in items:
            if isinstance(item, dict):
                host = item.get("host") or item.get("domain")
                if isinstance(host, str):
                    out.append(host)
        return out
    except json.JSONDecodeError:
        pass

    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
            if isinstance(item, dict):
                host = item.get("host") or item.get("domain")
                if isinstance(host, str):
                    out.append(host)
            elif isinstance(item, str):
                out.append(item)
        except json.JSONDecodeError:
            # Older/odd builds may emit plain lines; keep only plausible FQDNs.
            if normalize_domain(line):
                out.append(line)
    return out


def resolve_hosts(
    hostnames: Sequence[str],
    *,
    scope: ScopeManager,
    resolvers: Sequence[str],
    timeout: float,
    lifetime: float,
    max_workers: int = 8,
    audit: Optional[Any] = None,
) -> dict[str, list[str]]:
    """Resolve A/AAAA records with dnspython, filtering every IP through scope."""
    if not hostnames:
        return {}
    try:
        import dns.exception
        import dns.resolver
    except ImportError as exc:
        raise ReconError(
            "dnspython is required for DNS resolution; install requirements.txt"
        ) from exc

    def make_resolver() -> "dns.resolver.Resolver":
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = list(resolvers) or ["1.1.1.1"]
        resolver.timeout = float(timeout)
        resolver.lifetime = float(lifetime)
        return resolver

    def resolve_one(hostname: str) -> tuple[str, list[str]]:
        resolver = make_resolver()
        ips: list[str] = []
        for rdtype in ("A", "AAAA"):
            try:
                answers = resolver.resolve(hostname, rdtype)
            except (dns.exception.DNSException, ValueError) as exc:
                logger.debug("DNS %s lookup failed for %s: %s", rdtype, hostname, exc)
                continue
            for answer in answers:
                ip = str(answer).strip().rstrip(".")
                decision = scope.check_ip(ip, hostname=hostname)
                if decision.allowed and decision.target not in ips:
                    ips.append(decision.target)
                elif not decision.allowed and audit:
                    audit.log("resolved_ip_dropped", host=hostname, ip=ip, reason=decision.reason)
        return hostname, ips

    resolved: dict[str, list[str]] = {}
    with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
        futures = {pool.submit(resolve_one, h): h for h in hostnames}
        for future in as_completed(futures):
            hostname = futures[future]
            try:
                host, ips = future.result()
            except Exception as exc:  # noqa: BLE001 - isolate per-host failures
                logger.warning("Unexpected DNS error for %s: %s", hostname, exc)
                if audit:
                    audit.log_tool_error("dns", f"{hostname}: {exc}")
                continue
            resolved[host] = ips
    logger.info(
        "Resolved %d/%d authorized hostnames to in-scope IPs",
        sum(1 for ips in resolved.values() if ips), len(hostnames),
    )
    return resolved
