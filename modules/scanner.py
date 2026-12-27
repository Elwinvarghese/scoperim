"""Phase 2: two-stage active scanning and HTTP fingerprinting.

Stage A uses ``masscan`` strictly for fast TCP port discovery at the configured
rate, Stage B feeds *only* those open ports to ``nmap -sV -Pn -T3 -oX -`` (no
NSE scripts, no OS detection, no aggressive timing), and Stage C probes only
live web ports with ``httpx -silent -json -title -tech-detect -status-code``.

Command builders are pure functions shared with ``--dry-run`` so the printed
commands are byte-for-byte identical to the commands executed.
"""

from __future__ import annotations

import json
import logging
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Optional, Sequence
from urllib.parse import urlsplit

from modules.database import HttpRecord, PortRecord, ServiceRecord
from modules.scope import ScopeManager, parse_ip_address

logger = logging.getLogger("easm.scanner")

_FORBIDDEN_NMAP_FLAGS = {"-sC", "-A", "-O", "--script", "--script-all"}
_HTTP_SERVICE_HINTS = ("http", "https", "web", "www", "nginx", "apache", "tomcat")


class ScanError(Exception):
    """Fatal error in external scanner execution."""


@dataclass(frozen=True)
class ScannerConfig:
    masscan_binary: str = "masscan"
    nmap_binary: str = "nmap"
    httpx_binary: str = "httpx"
    masscan_rate: int = 500
    masscan_ports: str = "1-1000"
    masscan_timeout: int = 900
    nmap_timeout: int = 900
    httpx_timeout: int = 600
    web_ports: tuple[int, ...] = (80, 443, 8080, 8443, 8000, 8888)
    httpx_timeout_seconds: int = 10
    httpx_concurrency: int = 20
    max_ports_per_host: int = 100
    forbid_nse_scripts: bool = True


@dataclass
class ScanResult:
    ports: list[PortRecord] = field(default_factory=list)
    services: list[ServiceRecord] = field(default_factory=list)
    http: list[HttpRecord] = field(default_factory=list)
    raw_outputs: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class HttpxPlan:
    command: list[str]
    stdin_targets: tuple[str, ...]


# ----------------------------------------------------------------- pure builders


def build_masscan_command(
    ips: Sequence[str],
    cfg: ScannerConfig,
    *,
    exclusions: Sequence[str] = (),
) -> list[str]:
    """Build Stage A command; ``-oJ -`` emits JSON to stdout."""
    if cfg.masscan_rate <= 0:
        raise ValueError("masscan_rate must be > 0 (conservative default: 500)")
    targets = sorted(set(ips))
    if not targets:
        return []
    argv = [
        cfg.masscan_binary, "-p", cfg.masscan_ports,
        "--rate", str(cfg.masscan_rate), "-oJ", "-",
    ]
    if exclusions:
        argv += ["--exclude", ",".join(sorted(set(exclusions)))]
    return argv + targets


def build_nmap_commands(
    host_ports: dict[str, Sequence[int]], cfg: ScannerConfig
) -> list[list[str]]:
    """Build targeted Stage B commands from masscan's open ports only."""
    commands: list[list[str]] = []
    for host in sorted(host_ports):
        ports = sorted({int(p) for p in host_ports[host] if 1 <= int(p) <= 65535})
        if not ports:
            continue
        ports = ports[: cfg.max_ports_per_host]
        argv = [
            cfg.nmap_binary, "-sV", "-Pn", "-T3", "-oX", "-",
            "-p", ",".join(str(p) for p in ports), host,
        ]
        if cfg.forbid_nse_scripts:
            assert not any(tok in _FORBIDDEN_NMAP_FLAGS or tok.startswith("--script")
                           for tok in argv), "NSE script flag detected in nmap command"
        commands.append(argv)
    return commands


def build_httpx_plan(
    targets: Sequence[str], cfg: ScannerConfig
) -> HttpxPlan:
    """Build Stage C command; targets are piped to httpx via stdin."""
    argv = [
        cfg.httpx_binary, "-silent", "-json", "-title", "-tech-detect", "-status-code",
        "-timeout", str(cfg.httpx_timeout_seconds),
        "-c", str(cfg.httpx_concurrency),
    ]
    return HttpxPlan(command=argv, stdin_targets=tuple(dict.fromkeys(targets)))


def select_web_targets(
    ports: Sequence[PortRecord],
    services: Sequence[ServiceRecord],
    web_ports: Sequence[int],
) -> list[str]:
    """Select live ``host:port`` targets for httpx from open ports only."""
    web_port_set = set(web_ports)
    for svc in services:
        name = (svc.name or "").lower()
        if any(hint in name for hint in _HTTP_SERVICE_HINTS):
            web_port_set.add(svc.port)
    targets = {
        f"{rec.host}:{rec.port}"
        for rec in ports
        if rec.port in web_port_set
    }
    return sorted(targets)


# --------------------------------------------------------------------- execution


def _run_binary(
    argv: Sequence[str],
    *,
    timeout: int,
    phase: str,
    audit: Optional[Any],
    stdin_data: Optional[str] = None,
) -> tuple[Optional[str], Optional[int], Optional[str]]:
    """Execute one external binary with a hard timeout and structured errors.

    Returns ``(stdout, returncode, error_message)``. On timeout, partial stdout
    is returned so already-confirmed open ports are not discarded.
    """
    if audit:
        audit.log_command(phase, argv)
    logger.info("Executing %s: %s", phase, " ".join(argv))
    try:
        proc = subprocess.run(
            list(argv),
            input=stdin_data,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        partial = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) \
            else (exc.stdout or "")
        msg = f"{phase} timed out after {timeout}s"
        logger.error(msg)
        if audit:
            audit.log_tool_error(phase, msg)
        return partial, None, msg
    except OSError as exc:
        msg = f"Unable to execute {phase}: {exc}"
        logger.error(msg)
        if audit:
            audit.log_tool_error(phase, str(exc))
        raise ScanError(msg) from exc

    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()[:1000]
        logger.warning("%s exited %d: %s", phase, proc.returncode, stderr)
        if audit:
            audit.log_tool_error(phase, stderr, proc.returncode)
    return proc.stdout or "", proc.returncode, None


def run_masscan(
    ips: Sequence[str],
    *,
    cfg: ScannerConfig,
    scope: ScopeManager,
    audit: Optional[Any] = None,
    exclusions: Sequence[str] = (),
) -> tuple[list[PortRecord], str]:
    """Run Stage A and return scope-verified open TCP ports."""
    argv = build_masscan_command(ips, cfg, exclusions=exclusions)
    if not argv:
        return [], ""
    raw, _rc, _err = _run_binary(
        argv, timeout=cfg.masscan_timeout, phase="masscan", audit=audit
    )
    ports = _parse_masscan_output(raw or "", scope=scope)
    logger.info("masscan discovered %d authorized open ports", len(ports))
    return ports, raw or ""


def _parse_masscan_output(raw: str, *, scope: ScopeManager) -> list[PortRecord]:
    """Parse masscan -oJ output (JSON array or NDJSON) with scope filtering."""
    text = (raw or "").strip()
    if not text:
        return []
    try:
        payload = json.loads(text)
        entries = payload if isinstance(payload, list) else [payload]
    except json.JSONDecodeError:
        entries = []
        for line in text.splitlines():
            cleaned = line.strip().lstrip("[").rstrip("]").rstrip(",").strip()
            if not cleaned or cleaned in ("[", "]"):
                continue
            try:
                entries.append(json.loads(cleaned))
            except json.JSONDecodeError:
                logger.debug("Ignoring unparsable masscan line: %s", line[:200])

    results: list[PortRecord] = []
    seen: set[tuple[str, int, str]] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        ip_raw = entry.get("ip")
        if not isinstance(ip_raw, str):
            continue
        decision = scope.validate_active_target(ip_raw)
        if not decision.allowed:
            continue  # already logged by ScopeManager
        ip = decision.target
        raw_ports = entry.get("ports") or []
        if isinstance(raw_ports, dict):
            raw_ports = list(raw_ports.values())
        for item in raw_ports:
            if not isinstance(item, dict) or str(item.get("status", "")).lower() != "open":
                continue
            try:
                port = int(item.get("port"))
            except (TypeError, ValueError):
                continue
            if not 1 <= port <= 65535:
                continue
            proto = str(item.get("proto") or item.get("protocol") or "tcp").lower()
            key = (ip, port, proto)
            if key not in seen:
                seen.add(key)
                results.append(PortRecord(host=ip, port=port, protocol=proto))
    return results


def run_nmap(
    ports: Sequence[PortRecord],
    *,
    cfg: ScannerConfig,
    scope: ScopeManager,
    audit: Optional[Any] = None,
) -> tuple[list[ServiceRecord], str]:
    """Run Stage B: service version detection on masscan-confirmed ports only."""
    host_ports: dict[str, list[int]] = {}
    for rec in ports:
        host_ports.setdefault(rec.host, []).append(rec.port)
    commands = build_nmap_commands(host_ports, cfg)
    services: list[ServiceRecord] = []
    raw_parts: list[str] = []

    for argv in commands:
        raw, _rc, _err = _run_binary(
            argv, timeout=cfg.nmap_timeout, phase="nmap", audit=audit
        )
        raw_parts.append(raw or "")
        services.extend(_parse_nmap_xml(raw or "", scope=scope))

    logger.info("nmap identified %d authorized service banners", len(services))
    return services, "\n".join(raw_parts)


def _parse_nmap_xml(raw: str, *, scope: ScopeManager) -> list[ServiceRecord]:
    """Parse nmap -oX - XML, keeping only in-scope open port/service records."""
    text = (raw or "").strip()
    if not text:
        return []
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        logger.warning("Could not parse nmap XML: %s", exc)
        return []

    results: list[ServiceRecord] = []
    for host_el in root.findall("host"):
        ip: Optional[str] = None
        for addr in host_el.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = (addr.get("addr") or "").strip()
                break
        if not ip:
            continue
        decision = scope.validate_active_target(ip)
        if not decision.allowed:
            continue
        ip = decision.target
        for port_el in host_el.findall("./ports/port"):
            state = port_el.find("state")
            if state is None or state.get("state") != "open":
                continue
            try:
                port = int(port_el.get("portid", "0"))
            except ValueError:
                continue
            if not 1 <= port <= 65535:
                continue
            proto = (port_el.get("protocol") or "tcp").lower()
            svc_el = port_el.find("service")
            results.append(
                ServiceRecord(
                    host=ip,
                    port=port,
                    protocol=proto,
                    name=(svc_el.get("name") if svc_el is not None else "") or "",
                    product=(svc_el.get("product") if svc_el is not None else "") or "",
                    version=(svc_el.get("version") if svc_el is not None else "") or "",
                    extrainfo=(svc_el.get("extrainfo") if svc_el is not None else "") or "",
                    method=(svc_el.get("method") if svc_el is not None else "") or "",
                )
            )
    return results


def run_httpx(
    targets: Sequence[str],
    *,
    cfg: ScannerConfig,
    scope: ScopeManager,
    audit: Optional[Any] = None,
) -> tuple[list[HttpRecord], str]:
    """Run Stage C with targets piped via stdin and parse httpx -json lines."""
    plan = build_httpx_plan(targets, cfg)
    if not plan.stdin_targets:
        return [], ""
    raw, _rc, _err = _run_binary(
        plan.command,
        timeout=cfg.httpx_timeout,
        phase="httpx",
        audit=audit,
        stdin_data="\n".join(plan.stdin_targets) + "\n",
    )
    records = _parse_httpx_output(raw or "", scope=scope)
    logger.info("httpx fingerprinted %d authorized web endpoints", len(records))
    return records, raw or ""


def _parse_httpx_output(raw: str, *, scope: ScopeManager) -> list[HttpRecord]:
    """Parse httpx -silent -json NDJSON output with strict scope re-validation."""
    results: list[HttpRecord] = []
    seen: set[tuple[str, int, str]] = set()

    for line in (raw or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            logger.debug("Ignoring unparsable httpx line: %s", line[:200])
            continue
        if not isinstance(item, dict):
            continue

        url = str(item.get("url") or "").strip()
        parsed = urlsplit(url) if url else None
        host = (parsed.hostname if parsed else None) or str(item.get("host") or "").strip()
        # httpx "host" often includes ":port"; strip it when no URL was present.
        if host.startswith("["):  # bracketed IPv6, optionally with :port
            host = host[1:].split("]", 1)[0]
        elif ":" in host:
            host = host.rsplit(":", 1)[0]
        if not host:
            continue

        is_ip = parse_ip_address(host) is not None
        if is_ip:
            decision = scope.validate_active_target(host)
        else:
            decision = scope.check_domain(host)
        if not decision.allowed:
            continue
        host = decision.target

        # Defense in depth: also verify the resolved IP reported by httpx.
        resolved_ip = item.get("ip")
        if isinstance(resolved_ip, str) and resolved_ip.strip():
            ip_decision = scope.validate_active_target(
                resolved_ip.strip(), hostname=None if is_ip else host
            )
            if not ip_decision.allowed:
                continue

        try:
            port = int(item.get("port") or (parsed.port if parsed else None) or 0)
        except (TypeError, ValueError):
            port = 0
        if not 1 <= port <= 65535:
            continue

        status_code = item.get("status_code")
        try:
            status_code = int(status_code) if status_code is not None else None
        except (TypeError, ValueError):
            status_code = None

        tech_raw = item.get("tech") or item.get("technologies") or []
        technologies = tuple(str(t) for t in tech_raw) if isinstance(tech_raw, list) else ()
        content_length = item.get("content_length")
        try:
            content_length = int(content_length) if content_length is not None else None
        except (TypeError, ValueError):
            content_length = None

        tls_raw = item.get("tls")
        tls = tls_raw if isinstance(tls_raw, dict) else None

        key = (host, port, url or f"http://{host}:{port}")
        if key in seen:
            continue
        seen.add(key)
        results.append(
            HttpRecord(
                host=host,
                port=port,
                url=url or f"http://{host}:{port}",
                status_code=status_code,
                title=str(item.get("title") or ""),
                server=str(item.get("server") or ""),
                content_type=str(item.get("content_type") or ""),
                content_length=content_length,
                technologies=technologies,
                tls=tls,
            )
        )
    return results


class Scanner:
    """Orchestrates the three active scanning stages for one authorized run."""

    def __init__(self, cfg: ScannerConfig, scope: ScopeManager, audit: Optional[Any] = None):
        self.cfg = cfg
        self.scope = scope
        self.audit = audit

    def scan(self, active_ips: Sequence[str], *, targets_only: bool = False) -> ScanResult:
        """Run Stage A -> B -> C (skipping B/C if no ports were found)."""
        result = ScanResult()
        verified_ips = self.scope.filter_ips(active_ips)
        if not verified_ips:
            logger.warning("No authorized IPs available for active scanning")
            return result

        exclusions = self.scope.excluded_cidr_arguments()
        result.ports, result.raw_outputs["masscan"] = run_masscan(
            verified_ips, cfg=self.cfg, scope=self.scope,
            audit=self.audit, exclusions=exclusions,
        )
        if targets_only or not result.ports:
            return result

        result.services, result.raw_outputs["nmap"] = run_nmap(
            result.ports, cfg=self.cfg, scope=self.scope, audit=self.audit
        )
        web_targets = select_web_targets(
            result.ports, result.services, self.cfg.web_ports
        )
        if web_targets:
            result.http, result.raw_outputs["httpx"] = run_httpx(
                web_targets, cfg=self.cfg, scope=self.scope, audit=self.audit
            )
        return result
