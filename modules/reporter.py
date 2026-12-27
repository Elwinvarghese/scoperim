"""Markdown diff reports, raw artifact retention, and structured JSONL audit log.

The audit log is append-only JSON Lines (one event per line). It records scope
drops, executed/ planned command lines, tool errors, and report paths so that
every active probe can be traced back to an explicit authorization decision.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Sequence, Union, TYPE_CHECKING

if TYPE_CHECKING:
    from modules.database import DiffResult
    from modules.scope import ScopeSummary

logger = logging.getLogger("easm.reporter")


def _secure_write_text(path: Path, content: str, *, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    try:
        os.chmod(path, mode)
    except OSError:
        logger.debug("Could not enforce permissions on %s", path)
    return path


def escape_md(value: Any) -> str:
    """Escape untrusted text before placing it in a Markdown table cell."""
    text = "" if value is None else str(value)
    return (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("\r", " ")
        .replace("\n", " ")
    )


class AuditLogger:
    """Append-only structured JSONL audit trail."""

    def __init__(self, path: Union[str, Path]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            _secure_write_text(self.path, "")

    def log(self, event: str, **fields: Any) -> None:
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": event,
            **fields,
        }
        try:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True, default=str) + "\n")
        except OSError:
            logger.exception("Failed to write audit event to %s", self.path)

    def log_drop(self, category: str, target: str, reason: str) -> None:
        self.log("scope_drop", category=category, target=target, reason=reason)

    def log_command(self, phase: str, argv: Sequence[str], *, dry_run: bool = False) -> None:
        self.log(
            "command_planned" if dry_run else "command_executed",
            phase=phase,
            argv=list(argv),
            dry_run=dry_run,
        )

    def log_tool_error(self, phase: str, error: str, exit_code: Optional[int] = None) -> None:
        self.log("tool_error", phase=phase, error=error, exit_code=exit_code)


def write_raw_artifact(
    reports_dir: Union[str, Path], scan_id: int, tool: str, raw_output: str
) -> Path:
    """Persist raw tool stdout for reproducibility and forensic review."""
    path = Path(reports_dir) / f"run_{scan_id}" / f"{tool}.txt"
    return _secure_write_text(path, raw_output or "")


def write_markdown_diff(
    diff: "DiffResult",
    output_path: Union[str, Path],
    *,
    scope: Optional["ScopeSummary"] = None,
    scan_stats: Optional[dict[str, Any]] = None,
) -> Path:
    """Render a clean, deterministic Markdown diff report for one scan run."""
    lines: list[str] = []
    lines.append("# EASM Scan Diff Report")
    lines.append("")
    lines.append(f"- **Current scan ID:** `{diff.current_scan_id}`")
    lines.append(f"- **Current finished at:** `{escape_md(diff.current_finished_at or 'n/a')}`")
    lines.append(f"- **Previous scan ID:** `{escape_md(diff.previous_scan_id or 'none (first run)')}`")
    lines.append(f"- **Previous finished at:** `{escape_md(diff.previous_finished_at or 'n/a')}`")
    lines.append(f"- **Generated at:** `{datetime.now(timezone.utc).isoformat(timespec='seconds')}`")
    lines.append("")

    if scan_stats:
        lines.append("## Scan Summary")
        lines.append("")
        lines.append("| Metric | Count |")
        lines.append("| --- | ---: |")
        for key, value in scan_stats.items():
            lines.append(f"| {escape_md(key)} | {escape_md(value)} |")
        lines.append("")

    lines.append("## Change Overview")
    lines.append("")
    lines.append("| Category | Count |")
    lines.append("| --- | ---: |")
    overview = (
        ("New hosts", len(diff.new_hosts)),
        ("Removed hosts", len(diff.removed_hosts)),
        ("Newly opened ports", len(diff.new_ports)),
        ("Closed ports", len(diff.closed_ports)),
        ("New services", len(diff.new_services)),
        ("Removed services", len(diff.removed_services)),
        ("Changed service versions", len(diff.changed_services)),
        ("New / changed HTTP status codes", len(diff.new_http_status_codes)),
        ("Removed HTTP findings", len(diff.removed_http)),
    )
    for label, count in overview:
        lines.append(f"| {label} | {count} |")
    lines.append("")

    if not diff.has_changes:
        lines.append("_No changes detected since the previous scan._")
        lines.append("")

    def section(title: str, items: Sequence[Any], *, empty_note: str = "None.") -> None:
        lines.append(f"## {title}")
        lines.append("")
        if not items:
            lines.append(empty_note)
            lines.append("")
            return
        for item in items:
            lines.append(f"- `{escape_md(item)}`")
        lines.append("")

    section("New Hosts", diff.new_hosts)
    section("Removed Hosts", diff.removed_hosts)
    section("Newly Opened Ports", diff.new_ports)
    section("Closed Ports", diff.closed_ports)
    section("New Services", diff.new_services)
    section("Removed Services", diff.removed_services)

    lines.append("## Changed Service Versions")
    lines.append("")
    if not diff.changed_services:
        lines.append("None.")
    else:
        lines.append("| Host:Port | Previous | Current |")
        lines.append("| --- | --- | --- |")
        for key, old, new in diff.changed_services:
            lines.append(
                f"| `{escape_md(key)}` | `{escape_md(old)}` | `{escape_md(new)}` |"
            )
    lines.append("")

    lines.append("## New / Changed HTTP Status Codes")
    lines.append("")
    if not diff.new_http_status_codes:
        lines.append("None.")
    else:
        lines.append("| URL | Previous | Current |")
        lines.append("| --- | ---: | ---: |")
        for url, old_code, new_code in diff.new_http_status_codes:
            lines.append(
                f"| `{escape_md(url)}` | {escape_md(old_code if old_code is not None else 'n/a')} "
                f"| {escape_md(new_code if new_code is not None else 'n/a')} |"
            )
    lines.append("")

    section("Removed HTTP Findings", diff.removed_http)

    if scope:
        lines.append("## Authorized Scope")
        lines.append("")
        lines.append("### Root Domains")
        lines.append("")
        for domain in scope.domains or ("(none)",):
            lines.append(f"- `{escape_md(domain)}`")
        lines.append("")
        lines.append("### IP / CIDR Blocks")
        lines.append("")
        for network in scope.networks or ("(none)",):
            lines.append(f"- `{escape_md(network)}`")
        lines.append("")
        lines.append("### Exclusions")
        lines.append("")
        excluded = list(scope.excluded_domains) + list(scope.excluded_networks)
        for entry in excluded or ("(none)",):
            lines.append(f"- `{escape_md(entry)}`")
        lines.append("")

    return _secure_write_text(Path(output_path), "\n".join(lines).rstrip() + "\n")


def prune_old_reports(reports_dir: Union[str, Path], *, keep: int = 30) -> int:
    """Remove oldest ``run_*`` artifact directories beyond ``keep`` most recent."""
    root = Path(reports_dir)
    if not root.is_dir() or keep <= 0:
        return 0
    runs = sorted(
        (p for p in root.iterdir() if p.is_dir() and p.name.startswith("run_")),
        key=lambda p: (p.stat().st_mtime, p.name),
        reverse=True,
    )
    import shutil
    removed = 0
    for stale in runs[keep:]:
        shutil.rmtree(stale, ignore_errors=True)
        removed += 1
    return removed
