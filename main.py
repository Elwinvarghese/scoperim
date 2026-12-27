#!/usr/bin/env python3
"""Authorized External Attack Surface Management (EASM) automation CLI.

Safety contract
---------------
* Active probing is impossible without an explicit ``scope.txt`` allowlist.
* Every discovered asset is validated by ``modules.scope.ScopeManager`` before
  and after every external tool invocation.
* ``--dry-run`` is strictly offline: it loads and validates scope/config, then
  prints the exact command lines that a live run would execute.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import shutil
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

from modules.database import Database
from modules.reporter import AuditLogger, prune_old_reports, write_markdown_diff, write_raw_artifact
from modules.scanner import HttpxPlan, Scanner, ScannerConfig, build_httpx_plan
from modules.scope import ScopeError, ScopeManager

BASE_DIR = Path(__file__).resolve().parent
REQUIRED_BINARIES = ("subfinder", "masscan", "nmap", "httpx")


class EasmError(Exception):
    """Configuration or preflight failure that should stop the run cleanly."""


DEFAULTS: dict[str, Any] = {
    "scope_file": "scope.txt",
    "exclude_file": "exclude.txt",
    "database_path": "easm_history.db",
    "reports_dir": "reports",
    "audit_log": "logs/audit.jsonl",
    "log_file": "logs/easm.log",
    "log_level": "INFO",
    "binaries": {name: name for name in REQUIRED_BINARIES},
    "limits": {
        "masscan_rate": 500,
        "subfinder_timeout": 600,
        "masscan_timeout": 900,
        "nmap_timeout": 900,
        "httpx_timeout": 600,
        "dns_timeout": 3.0,
        "dns_lifetime": 5.0,
        "dns_workers": 8,
        "dns_resolvers": ["1.1.1.1", "8.8.8.8"],
        "max_scope_ips": 4096,
        "max_discovered_hosts": 5000,
        "max_ports_per_host": 100,
    },
    "scan": {
        "masscan_ports": "1-1000",
        "web_ports": [80, 443, 8080, 8443, 8000, 8888],
        "httpx_timeout_seconds": 10,
        "httpx_concurrency": 20,
    },
    "safety": {
        "require_explicit_scope": True,
        "require_ip_in_scope_for_domains": True,
        "forbid_nse_scripts": True,
    },
}


class JsonFormatter(logging.Formatter):
    """Structured log records for the on-disk audit/log file."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, sort_keys=True)


def setup_logging(level_name: str, log_path: Path) -> None:
    level = getattr(logging, str(level_name).upper(), logging.INFO)
    root = logging.getLogger("easm")
    root.setLevel(level)
    root.handlers.clear()

    console = logging.StreamHandler(sys.stdout)
    console.setLevel(level)
    console.setFormatter(logging.Formatter("%(levelname)-7s %(name)s: %(message)s"))
    root.addHandler(console)

    log_path.parent.mkdir(parents=True, exist_ok=True)
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(level)
    file_handler.setFormatter(JsonFormatter())
    root.addHandler(file_handler)


def resolve_path(value: str, config_path: Path) -> Path:
    path = Path(value).expanduser()
    return path if path.is_absolute() else (config_path.parent / path)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(path: Path) -> dict[str, Any]:
    try:
        import yaml
    except ImportError as exc:
        raise EasmError("PyYAML is required: pip install -r requirements.txt") from exc
    if not path.is_file():
        raise EasmError(f"Configuration file not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise EasmError(f"Invalid config.yaml: {exc}") from exc
    if not isinstance(raw, dict):
        raise EasmError("config.yaml must contain a YAML mapping")
    cfg = _deep_merge(DEFAULTS, raw)

    limits = cfg["limits"]
    for key in (
        "masscan_rate", "subfinder_timeout", "masscan_timeout", "nmap_timeout",
        "httpx_timeout", "max_scope_ips", "max_discovered_hosts", "max_ports_per_host",
    ):
        try:
            limits[key] = int(limits[key])
        except (TypeError, ValueError) as exc:
            raise EasmError(f"limits.{key} must be an integer") from exc
        if limits[key] <= 0:
            raise EasmError(f"limits.{key} must be > 0")
    return cfg


def verify_binaries(binary_config: dict[str, Any]) -> dict[str, str]:
    """Confirm every required Linux binary is present and executable via shutil.which."""
    resolved: dict[str, str] = {}
    for name in REQUIRED_BINARIES:
        spec = str(binary_config.get(name) or name)
        found = shutil.which(spec)
        if not found:
            raise EasmError(
                f"Required binary '{spec}' is missing or not executable. "
                "Install subfinder, httpx, masscan, and nmap (see README.md), "
                "or point config.yaml binaries.<name> at the absolute path."
            )
        resolved[name] = found
    return resolved


def sha256_file(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    except OSError:
        return ""


def make_scanner_config(cfg: dict[str, Any], binaries: dict[str, str], args: argparse.Namespace) -> ScannerConfig:
    limits, scan, safety = cfg["limits"], cfg["scan"], cfg["safety"]
    rate = args.rate if args.rate is not None else limits["masscan_rate"]
    if rate <= 0:
        raise EasmError("--rate must be > 0")
    return ScannerConfig(
        masscan_binary=binaries["masscan"],
        nmap_binary=binaries["nmap"],
        httpx_binary=binaries["httpx"],
        masscan_rate=rate,
        masscan_ports=args.ports or str(scan["masscan_ports"]),
        masscan_timeout=limits["masscan_timeout"],
        nmap_timeout=limits["nmap_timeout"],
        httpx_timeout=limits["httpx_timeout"],
        web_ports=tuple(int(p) for p in scan["web_ports"]),
        httpx_timeout_seconds=int(scan["httpx_timeout_seconds"]),
        httpx_concurrency=int(scan["httpx_concurrency"]),
        max_ports_per_host=limits["max_ports_per_host"],
        forbid_nse_scripts=bool(safety["forbid_nse_scripts"]),
    )


def _print_cmd(label: str, argv: Sequence[str], *, stdin_targets: Sequence[str] = ()) -> None:
    print(f"  {label}: {' '.join(argv)}")
    if stdin_targets:
        print(f"    stdin ({len(stdin_targets)} targets):")
        for target in stdin_targets[:10]:
            print(f"      {target}")
        if len(stdin_targets) > 10:
            print(f"      ... ({len(stdin_targets) - 10} more)")


def run_dry_run(
    args: argparse.Namespace,
    cfg: dict[str, Any],
    binaries: dict[str, str],
    scope: ScopeManager,
    scanner_cfg: ScannerConfig,
    audit: AuditLogger,
) -> int:
    from modules.recon import plan_subfinder_commands
    from modules.scanner import build_masscan_command

    summary = scope.summary()
    print("\n=== DRY RUN (offline: no passive or active network probes executed) ===")
    print(f"Authorized root domains : {', '.join(summary.domains) or '(none)'}")
    print(f"Authorized IP networks  : {', '.join(summary.networks) or '(none)'}")
    print(f"Excluded domains        : {', '.join(summary.excluded_domains) or '(none)'}")
    print(f"Excluded IP networks    : {', '.join(summary.excluded_networks) or '(none)'}")
    print(f"Binaries                : {', '.join(f'{k}={v}' for k, v in binaries.items())}")

    domains = _selected_domains(args, scope)
    print("\nPhase 1 - Passive OSINT (subfinder -silent -oJ) + DNS resolution (dnspython):")
    for argv in plan_subfinder_commands(domains, binary=binaries["subfinder"]):
        audit.log_command("subfinder", argv, dry_run=True)
        _print_cmd("subfinder", argv)
    if not args.skip_passive:
        print("  dns: resolve A/AAAA via dnspython, validate every hostname and IP against scope")

    ips = scope.dry_run_ips()
    print("\nPhase 2 - Stage A (masscan, rate-limited port discovery):")
    if ips:
        argv = build_masscan_command(
            ips, scanner_cfg, exclusions=scope.excluded_cidr_arguments()
        )
    else:
        # No IP/CIDR in scope.txt: IPs come from Phase 1 DNS results at runtime.
        argv = [
            binaries["masscan"], "-p", scanner_cfg.masscan_ports,
            "--rate", str(scanner_cfg.masscan_rate), "-oJ", "-",
        ]
        if scope.excluded_cidr_arguments():
            argv += ["--exclude", ",".join(scope.excluded_cidr_arguments())]
        argv.append("<phase-1-authorized-ips>")
    audit.log_command("masscan", argv, dry_run=True)
    _print_cmd("masscan", argv)

    print("\nPhase 2 - Stage B (nmap -sV -Pn -T3 -oX -, open ports from masscan only):")
    example_host = ips[0] if ips else "<verified-open-host>"
    nmap_argv = [
        binaries["nmap"], "-sV", "-Pn", "-T3", "-oX", "-",
        "-p", "<masscan-open-ports>", example_host,
    ]
    audit.log_command("nmap", nmap_argv, dry_run=True)
    _print_cmd("nmap", nmap_argv)

    print("\nPhase 2 - Stage C (httpx -silent -json -title -tech-detect -status-code):")
    httpx_plan: HttpxPlan = build_httpx_plan(
        (f"{example_host}:<live-web-port>",), scanner_cfg
    )
    audit.log_command("httpx", httpx_plan.command, dry_run=True)
    _print_cmd("httpx", httpx_plan.command, stdin_targets=httpx_plan.stdin_targets)

    print("\nPhase 3 - SQLite upsert + historical diff + Markdown report (no network I/O).")
    print("Dry-run validation complete; scope is explicit and ready for a live run.\n")
    return 0


def _selected_domains(args: argparse.Namespace, scope: ScopeManager) -> list[str]:
    if args.domains:
        selected = []
        for raw in args.domains:
            decision = scope.check_domain(raw)
            if decision.allowed:
                selected.append(decision.target)
        if not selected:
            raise ScopeError("None of the --domains values are authorized by scope.txt")
        return selected
    return sorted(scope.allowed_domains)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Authorized Linux EASM automation with scope enforcement and SQLite history.",
    )
    parser.add_argument("--config", default=str(BASE_DIR / "config.yaml"), help="Path to config.yaml")
    parser.add_argument("--scope", help="Override scope.txt allowlist path")
    parser.add_argument("--exclude", help="Override exclude.txt blocklist path")
    parser.add_argument("--db", help="Override SQLite database path")
    parser.add_argument("--reports-dir", help="Override Markdown/artifacts report directory")
    parser.add_argument("--dry-run", action="store_true", help="Validate scope and print exact commands without active probes")
    parser.add_argument("--rate", type=int, help="Override masscan --rate (packets/sec, default 500)")
    parser.add_argument("--ports", help="Override masscan -p port specification")
    parser.add_argument("--domains", nargs="+", help="Limit passive discovery to specific authorized root domains")
    parser.add_argument("--skip-passive", action="store_true", help="Skip subfinder + DNS; scan only in-scope IP networks")
    parser.add_argument("--skip-active", action="store_true", help="Passive discovery and history storage only")
    parser.add_argument("--check-binaries", action="store_true", help="Verify required Linux binaries and exit")
    parser.add_argument("--verbose", action="store_true", help="Enable DEBUG logging")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    config_path = Path(args.config).resolve()
    try:
        cfg = load_config(config_path)
        level = "DEBUG" if args.verbose else cfg["log_level"]
        log_path = resolve_path(str(cfg["log_file"]), config_path)
        setup_logging(level, log_path)
        audit = AuditLogger(resolve_path(str(cfg["audit_log"]), config_path))
        logger = logging.getLogger("easm.main")

        binaries = verify_binaries(cfg["binaries"])
        if args.check_binaries:
            for name, path in binaries.items():
                print(f"{name}: {path}")
            return 0

        scope_path = resolve_path(args.scope or str(cfg["scope_file"]), config_path)
        exclude_cfg = cfg.get("exclude_file")
        exclude_path = (
            resolve_path(args.exclude or str(exclude_cfg), config_path)
            if (args.exclude or exclude_cfg) else None
        )
        if exclude_path and not exclude_path.is_file():
            logger.info("No exclude.txt blocklist found at %s", exclude_path)
            exclude_path = None

        safety = cfg["safety"]
        if not scope_path.is_file() and safety["require_explicit_scope"]:
            raise ScopeError(
                f"Explicit scope.txt allowlist is required but missing: {scope_path}"
            )
        scope = ScopeManager(
            scope_path,
            exclude_path,
            require_ip_in_scope_for_domains=bool(safety["require_ip_in_scope_for_domains"]),
            max_scope_ips=cfg["limits"]["max_scope_ips"],
            on_drop=audit.log_drop,
        )
        scanner_cfg = make_scanner_config(cfg, binaries, args)
        audit.log(
            "run_start",
            dry_run=args.dry_run,
            config=str(config_path),
            scope=str(scope_path),
            exclude=str(exclude_path) if exclude_path else None,
            masscan_rate=scanner_cfg.masscan_rate,
            masscan_ports=scanner_cfg.masscan_ports,
        )

        if args.dry_run:
            return run_dry_run(args, cfg, binaries, scope, scanner_cfg, audit)

        # ------------------------------------------------------------ live run
        from modules.recon import resolve_hosts, run_subfinder

        db_path = resolve_path(args.db or str(cfg["database_path"]), config_path)
        reports_dir = resolve_path(args.reports_dir or str(cfg["reports_dir"]), config_path)
        limits = cfg["limits"]

        with Database(db_path) as db:
            scan_id = db.create_scan(
                config_hash=sha256_file(config_path),
                scope_hash=sha256_file(scope_path),
            )
            try:
                hostnames: list[str] = []
                resolved: dict[str, list[str]] = {}
                raw_outputs: dict[str, str] = {}
                active_ips = scope.dry_run_ips()

                if not args.skip_passive:
                    domains = _selected_domains(args, scope)
                    recon = run_subfinder(
                        domains,
                        binary=binaries["subfinder"],
                        timeout=limits["subfinder_timeout"],
                        scope=scope,
                        audit=audit,
                    )
                    hostnames = recon.hostnames[: limits["max_discovered_hosts"]]
                    raw_outputs["subfinder"] = "\n".join(
                        f"# domain: {domain}\n{out}"
                        for domain, out in recon.raw_outputs.items()
                    )
                    resolved = resolve_hosts(
                        hostnames,
                        scope=scope,
                        resolvers=cfg["limits"]["dns_resolvers"],
                        timeout=float(limits["dns_timeout"]),
                        lifetime=float(limits["dns_lifetime"]),
                        max_workers=int(limits["dns_workers"]),
                        audit=audit,
                    )
                    for ips in resolved.values():
                        active_ips.extend(ips)

                # Final authorization gate before any active probe.
                active_ips = scope.filter_ips(active_ips)

                scanner = Scanner(scanner_cfg, scope, audit)
                scan_result = scanner.scan(active_ips, targets_only=args.skip_active)
                raw_outputs.update(scan_result.raw_outputs)

                all_hosts = set(hostnames) | set(active_ips)
                all_hosts.update(rec.host for rec in scan_result.ports)
                all_hosts.update(rec.host for rec in scan_result.http)

                db.record_scan(
                    scan_id,
                    hosts=all_hosts,
                    ports=scan_result.ports,
                    services=scan_result.services,
                    http=scan_result.http,
                )
                previous_id = db.get_previous_completed_scan(scan_id)
                stats = {
                    "Authorized hostnames": len(hostnames),
                    "In-scope active IPs": len(active_ips),
                    "Open ports": len(scan_result.ports),
                    "Service banners": len(scan_result.services),
                    "HTTP findings": len(scan_result.http),
                }
                db.finish_scan(scan_id, status="completed", summary=stats)
                diff = db.diff(previous_id, scan_id)

                artifact_paths = {
                    tool: write_raw_artifact(reports_dir, scan_id, tool, raw)
                    for tool, raw in raw_outputs.items() if raw.strip()
                }
                report_path = write_markdown_diff(
                    diff,
                    reports_dir / f"run_{scan_id}" / "diff.md",
                    scope=scope.summary(),
                    scan_stats=stats,
                )
                pruned = prune_old_reports(reports_dir, keep=30)
                audit.log(
                    "run_complete",
                    scan_id=scan_id,
                    previous_scan_id=previous_id,
                    report=str(report_path),
                    artifacts={k: str(v) for k, v in artifact_paths.items()},
                    pruned_runs=pruned,
                    **stats,
                )
                logger.info("Scan #%d complete; Markdown report: %s", scan_id, report_path)
                print(f"\nScan #{scan_id} complete")
                print(f"  Hosts: {len(hostnames)} | IPs: {len(active_ips)} | "
                      f"Ports: {len(scan_result.ports)} | Services: {len(scan_result.services)} | "
                      f"HTTP: {len(scan_result.http)}")
                print(f"  Diff vs previous scan #{previous_id or 'none'}: "
                      f"{'changes detected' if diff.has_changes else 'no changes'}")
                print(f"  Report: {report_path}")
                return 0
            except Exception as exc:  # noqa: BLE001 - ensure failed scans are recorded
                db.finish_scan(scan_id, status="failed", summary={"error": str(exc)})
                audit.log("run_failed", scan_id=scan_id, error=str(exc))
                logger.exception("Scan #%d failed", scan_id)
                return 1

    except (EasmError, ScopeError, OSError) as exc:
        logging.getLogger("easm.main").error("%s", exc)
        return 2
    except KeyboardInterrupt:
        logging.getLogger("easm.main").warning("Interrupted by user")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
