"""Normalized SQLite storage, upserts, and historical scan diffing.

Schema invariants
-----------------
* ``hosts``, ``ports``, ``services``, and ``http_metadata`` are durable entities
  carrying ``first_seen`` / ``last_seen`` UTC timestamps.
* ``*_observations`` join tables record exactly which entities were seen in a
  given scan, so a diff between two runs never depends on mutable "current"
  columns and historical fidelity is preserved.
* Service banners and HTTP metadata are immutable per distinct signature;
  repeated observations only advance ``last_seen``. A version or status-code
  change creates a new entity, which the diff reports explicitly.
* Every SQL statement uses bound parameters; no user input is interpolated.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

logger = logging.getLogger("easm.database")

SCHEMA_VERSION = 1


def utc_now() -> str:
    """ISO-8601 UTC timestamp (second precision)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class PortRecord:
    host: str
    port: int
    protocol: str = "tcp"


@dataclass(frozen=True)
class ServiceRecord:
    host: str
    port: int
    protocol: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    method: str = ""


@dataclass(frozen=True)
class HttpRecord:
    host: str
    port: int
    url: str
    status_code: Optional[int] = None
    title: str = ""
    server: str = ""
    content_type: str = ""
    content_length: Optional[int] = None
    technologies: tuple[str, ...] = ()
    tls: Optional[dict[str, Any]] = None


@dataclass
class ScanSnapshot:
    """Materialized view of the entities observed during one scan."""

    hosts: dict[str, str] = field(default_factory=dict)  # host -> host_type
    ports: dict[tuple[str, int, str], dict[str, Any]] = field(default_factory=dict)
    services: dict[tuple[str, int, str], str] = field(default_factory=dict)
    http: dict[tuple[str, int, str], dict[str, Any]] = field(default_factory=dict)


@dataclass
class DiffResult:
    """Changes between the previous completed scan and the current scan."""

    previous_scan_id: Optional[int] = None
    current_scan_id: Optional[int] = None
    previous_finished_at: Optional[str] = None
    current_finished_at: Optional[str] = None

    new_hosts: list[str] = field(default_factory=list)
    removed_hosts: list[str] = field(default_factory=list)
    new_ports: list[str] = field(default_factory=list)
    closed_ports: list[str] = field(default_factory=list)
    new_services: list[str] = field(default_factory=list)
    removed_services: list[str] = field(default_factory=list)
    changed_services: list[tuple[str, str, str]] = field(default_factory=list)
    # (url, old_status_code_or_None, new_status_code_or_None)
    new_http_status_codes: list[tuple[str, Optional[int], Optional[int]]] = field(default_factory=list)
    removed_http: list[str] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return any(
            (
                self.new_hosts, self.removed_hosts, self.new_ports, self.closed_ports,
                self.new_services, self.removed_services, self.changed_services,
                self.new_http_status_codes, self.removed_http,
            )
        )


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL CHECK(status IN ('running', 'completed', 'failed')),
    config_hash TEXT DEFAULT '',
    scope_hash TEXT DEFAULT '',
    summary_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL UNIQUE,
    host_type TEXT NOT NULL CHECK(host_type IN ('domain', 'ip')),
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
    protocol TEXT NOT NULL DEFAULT 'tcp',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(host_id, port, protocol)
);

CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    port_id INTEGER NOT NULL REFERENCES ports(id) ON DELETE CASCADE,
    name TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    extrainfo TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(port_id, name, product, version, extrainfo, method)
);

CREATE TABLE IF NOT EXISTS http_metadata (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
    url TEXT NOT NULL,
    status_code INTEGER,
    title TEXT NOT NULL DEFAULT '',
    server TEXT NOT NULL DEFAULT '',
    content_type TEXT NOT NULL DEFAULT '',
    content_length INTEGER,
    technologies_json TEXT NOT NULL DEFAULT '[]',
    tls_json TEXT NOT NULL DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(host_id, port, url, status_code, title, server,
           content_type, content_length, technologies_json)
);

CREATE TABLE IF NOT EXISTS host_observations (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    PRIMARY KEY (scan_id, host_id)
);

CREATE TABLE IF NOT EXISTS port_observations (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    port_id INTEGER NOT NULL REFERENCES ports(id) ON DELETE CASCADE,
    PRIMARY KEY (scan_id, port_id)
);

CREATE TABLE IF NOT EXISTS service_observations (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    PRIMARY KEY (scan_id, service_id)
);

CREATE TABLE IF NOT EXISTS http_observations (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    http_id INTEGER NOT NULL REFERENCES http_metadata(id) ON DELETE CASCADE,
    PRIMARY KEY (scan_id, http_id)
);

CREATE INDEX IF NOT EXISTS idx_ports_host ON ports(host_id);
CREATE INDEX IF NOT EXISTS idx_services_port ON services(port_id);
CREATE INDEX IF NOT EXISTS idx_http_host_port ON http_metadata(host_id, port);
"""


def _service_label(name: str, product: str, version: str, extrainfo: str = "") -> str:
    parts = [p.strip() for p in (name, product, version, extrainfo) if p and p.strip()]
    return " ".join(parts) or "unknown"


class Database:
    """Thread-unaware SQLite wrapper intended for single-process CLI runs."""

    def __init__(self, path: Union[str, Path]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.init_schema()

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        self.conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        try:
            with self.conn:
                yield self.conn
        except sqlite3.Error:
            logger.exception("Database transaction failed")
            raise

    def init_schema(self) -> None:
        with self.transaction() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES (?, ?)",
                ("schema_version", str(SCHEMA_VERSION)),
            )
        logger.info("SQLite schema ready at %s", self.path)

    # --------------------------------------------------------------- scan runs

    def create_scan(
        self, *, config_hash: str = "", scope_hash: str = ""
    ) -> int:
        with self.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO scans(started_at, status, config_hash, scope_hash) "
                "VALUES (?, 'running', ?, ?)",
                (utc_now(), config_hash, scope_hash),
            )
            scan_id = int(cur.lastrowid)
        logger.info("Started scan #%d", scan_id)
        return scan_id

    def finish_scan(
        self, scan_id: int, *, status: str = "completed", summary: Optional[dict[str, Any]] = None
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                "UPDATE scans SET finished_at = ?, status = ?, summary_json = ? WHERE id = ?",
                (utc_now(), status, json.dumps(summary or {}, sort_keys=True), scan_id),
            )
        logger.info("Finished scan #%d with status=%s", scan_id, status)

    def get_previous_completed_scan(self, current_scan_id: int) -> Optional[int]:
        row = self.conn.execute(
            "SELECT id FROM scans WHERE status = 'completed' AND id < ? "
            "ORDER BY id DESC LIMIT 1",
            (current_scan_id,),
        ).fetchone()
        return int(row["id"]) if row else None

    def get_scan(self, scan_id: int) -> Optional[dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return dict(row) if row else None

    # ------------------------------------------------------------------ upserts

    def _upsert_host(self, conn: sqlite3.Connection, host: str, host_type: str, now: str) -> int:
        conn.execute(
            "INSERT INTO hosts(host, host_type, first_seen, last_seen) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(host) DO UPDATE SET last_seen = excluded.last_seen",
            (host, host_type, now, now),
        )
        return int(conn.execute("SELECT id FROM hosts WHERE host = ?", (host,)).fetchone()["id"])

    def _upsert_port(
        self, conn: sqlite3.Connection, host_id: int, port: int, protocol: str, now: str
    ) -> int:
        conn.execute(
            "INSERT INTO ports(host_id, port, protocol, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(host_id, port, protocol) DO UPDATE SET last_seen = excluded.last_seen",
            (host_id, port, protocol, now, now),
        )
        row = conn.execute(
            "SELECT id FROM ports WHERE host_id = ? AND port = ? AND protocol = ?",
            (host_id, port, protocol),
        ).fetchone()
        return int(row["id"])

    def _upsert_service(
        self,
        conn: sqlite3.Connection,
        port_id: int,
        name: str,
        product: str,
        version: str,
        extrainfo: str,
        method: str,
        now: str,
    ) -> int:
        conn.execute(
            "INSERT INTO services(port_id, name, product, version, extrainfo, method, "
            "first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(port_id, name, product, version, extrainfo, method) "
            "DO UPDATE SET last_seen = excluded.last_seen",
            (port_id, name, product, version, extrainfo, method, now, now),
        )
        row = conn.execute(
            "SELECT id FROM services WHERE port_id = ? AND name = ? AND product = ? "
            "AND version = ? AND extrainfo = ? AND method = ?",
            (port_id, name, product, version, extrainfo, method),
        ).fetchone()
        return int(row["id"])

    def _upsert_http(
        self,
        conn: sqlite3.Connection,
        host_id: int,
        rec: HttpRecord,
        now: str,
    ) -> int:
        tech_json = json.dumps(list(rec.technologies), sort_keys=True)
        tls_json = json.dumps(rec.tls or {}, sort_keys=True)
        conn.execute(
            "INSERT INTO http_metadata(host_id, port, url, status_code, title, server, "
            "content_type, content_length, technologies_json, tls_json, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(host_id, port, url, status_code, title, server, "
            "           content_type, content_length, technologies_json) "
            "DO UPDATE SET last_seen = excluded.last_seen, tls_json = excluded.tls_json",
            (
                host_id, rec.port, rec.url, rec.status_code, rec.title, rec.server,
                rec.content_type, rec.content_length, tech_json, tls_json, now, now,
            ),
        )
        row = conn.execute(
            "SELECT id FROM http_metadata WHERE host_id = ? AND port = ? AND url = ? "
            "AND status_code IS ? AND title = ? AND server = ? AND content_type = ? "
            "AND content_length IS ? AND technologies_json = ?",
            (
                host_id, rec.port, rec.url, rec.status_code, rec.title, rec.server,
                rec.content_type, rec.content_length, tech_json,
            ),
        ).fetchone()
        return int(row["id"])

    def record_scan(
        self,
        scan_id: int,
        *,
        hosts: Iterable[str] = (),
        ports: Iterable[PortRecord] = (),
        services: Iterable[ServiceRecord] = (),
        http: Iterable[HttpRecord] = (),
    ) -> None:
        """Persist one scan's observations in a single atomic transaction."""
        ports = list(ports)
        services = list(services)
        http = list(http)
        now = utc_now()
        with self.transaction() as conn:
            host_ids: dict[str, int] = {}
            for host in sorted({h.strip().lower() for h in hosts if h and h.strip()}):
                host_type = "ip" if _looks_like_ip(host) else "domain"
                host_ids[host] = self._upsert_host(conn, host, host_type, now)
                conn.execute(
                    "INSERT OR IGNORE INTO host_observations(scan_id, host_id) VALUES (?, ?)",
                    (scan_id, host_ids[host]),
                )

            port_ids: dict[tuple[str, int, str], int] = {}
            for rec in ports:
                host_id = host_ids.get(rec.host.lower())
                if host_id is None:
                    logger.debug("Skipping port for untracked host %s", rec.host)
                    continue
                key = (rec.host.lower(), rec.port, rec.protocol)
                port_ids[key] = self._upsert_port(conn, host_id, rec.port, rec.protocol, now)
                conn.execute(
                    "INSERT OR IGNORE INTO port_observations(scan_id, port_id) VALUES (?, ?)",
                    (scan_id, port_ids[key]),
                )

            for rec in services:
                key = (rec.host.lower(), rec.port, rec.protocol)
                port_id = port_ids.get(key)
                if port_id is None:
                    logger.debug("Skipping service for unobserved port %s", key)
                    continue
                svc_id = self._upsert_service(
                    conn, port_id, rec.name, rec.product, rec.version,
                    rec.extrainfo, rec.method, now,
                )
                conn.execute(
                    "INSERT OR IGNORE INTO service_observations(scan_id, service_id) VALUES (?, ?)",
                    (scan_id, svc_id),
                )

            for rec in http:
                host_id = host_ids.get(rec.host.lower())
                if host_id is None:
                    logger.debug("Skipping HTTP metadata for untracked host %s", rec.host)
                    continue
                http_id = self._upsert_http(conn, host_id, rec, now)
                conn.execute(
                    "INSERT OR IGNORE INTO http_observations(scan_id, http_id) VALUES (?, ?)",
                    (scan_id, http_id),
                )
        logger.info(
            "Recorded scan #%d: %d hosts, %d ports, %d services, %d HTTP findings",
            scan_id, len(host_ids), len(port_ids), len(services), len(http),
        )

    # --------------------------------------------------------- snapshots & diff

    def snapshot(self, scan_id: int) -> ScanSnapshot:
        snap = ScanSnapshot()
        for row in self.conn.execute(
            "SELECT h.host, h.host_type FROM host_observations o "
            "JOIN hosts h ON h.id = o.host_id WHERE o.scan_id = ?",
            (scan_id,),
        ):
            snap.hosts[row["host"]] = row["host_type"]

        for row in self.conn.execute(
            "SELECT h.host, p.port, p.protocol, p.first_seen, p.last_seen "
            "FROM port_observations o JOIN ports p ON p.id = o.port_id "
            "JOIN hosts h ON h.id = p.host_id WHERE o.scan_id = ?",
            (scan_id,),
        ):
            snap.ports[(row["host"], row["port"], row["protocol"])] = {
                "first_seen": row["first_seen"], "last_seen": row["last_seen"],
            }

        for row in self.conn.execute(
            "SELECT h.host, p.port, p.protocol, s.name, s.product, s.version, "
            "s.extrainfo, s.method FROM service_observations o "
            "JOIN services s ON s.id = o.service_id "
            "JOIN ports p ON p.id = s.port_id "
            "JOIN hosts h ON h.id = p.host_id WHERE o.scan_id = ?",
            (scan_id,),
        ):
            key = (row["host"], row["port"], row["protocol"])
            snap.services[key] = _service_label(
                row["name"], row["product"], row["version"], row["extrainfo"]
            )

        for row in self.conn.execute(
            "SELECT h.host, m.port, m.url, m.status_code, m.title, m.server, "
            "m.technologies_json FROM http_observations o "
            "JOIN http_metadata m ON m.id = o.http_id "
            "JOIN hosts h ON h.id = m.host_id WHERE o.scan_id = ?",
            (scan_id,),
        ):
            key = (row["host"], row["port"], row["url"])
            snap.http[key] = {
                "status_code": row["status_code"],
                "title": row["title"],
                "server": row["server"],
                "technologies": json.loads(row["technologies_json"] or "[]"),
            }
        return snap

    def diff(self, previous_scan_id: Optional[int], current_scan_id: int) -> DiffResult:
        """Compare two completed scans and classify every delta."""
        current = self.snapshot(current_scan_id)
        prev = self.snapshot(previous_scan_id) if previous_scan_id is not None else ScanSnapshot()
        result = DiffResult(
            previous_scan_id=previous_scan_id,
            current_scan_id=current_scan_id,
            previous_finished_at=(
                (self.get_scan(previous_scan_id) or {}).get("finished_at")
                if previous_scan_id is not None else None
            ),
            current_finished_at=(self.get_scan(current_scan_id) or {}).get("finished_at"),
        )

        result.new_hosts = sorted(set(current.hosts) - set(prev.hosts))
        result.removed_hosts = sorted(set(prev.hosts) - set(current.hosts))

        result.new_ports = sorted(
            f"{h}:{p}/{proto}" for h, p, proto in sorted(set(current.ports) - set(prev.ports))
        )
        result.closed_ports = sorted(
            f"{h}:{p}/{proto}" for h, p, proto in sorted(set(prev.ports) - set(current.ports))
        )

        cur_svc, prev_svc = set(current.services), set(prev.services)
        result.new_services = sorted(
            f"{h}:{p}/{proto} -> {current.services[(h, p, proto)]}"
            for h, p, proto in sorted(cur_svc - prev_svc)
            if (h, p, proto) in prev.ports
        )
        result.removed_services = sorted(
            f"{h}:{p}/{proto} -> {prev.services[(h, p, proto)]}"
            for h, p, proto in sorted(prev_svc - cur_svc)
            if (h, p, proto) in current.ports
        )
        result.changed_services = sorted(
            (
                f"{h}:{p}/{proto}",
                prev.services[(h, p, proto)],
                current.services[(h, p, proto)],
            )
            for h, p, proto in sorted(cur_svc & prev_svc)
            if prev.services[(h, p, proto)] != current.services[(h, p, proto)]
        )

        # Group HTTP findings by URL to detect both new URLs and status changes.
        prev_by_url: dict[str, set[Optional[int]]] = {}
        for (_h, _p, url), meta in prev.http.items():
            prev_by_url.setdefault(url, set()).add(meta["status_code"])
        for (_h, _p, url), meta in sorted(current.http.items()):
            prev_codes = prev_by_url.get(url)
            if prev_codes is None:
                result.new_http_status_codes.append((url, None, meta["status_code"]))
            elif meta["status_code"] not in prev_codes:
                old_code = sorted((c for c in prev_codes if c is not None), key=str)[-1] \
                    if any(c is not None for c in prev_codes) else None
                result.new_http_status_codes.append((url, old_code, meta["status_code"]))

        result.removed_http = sorted(
            f"{url} [{meta['status_code']}]"
            for (_h, _p, url), meta in prev.http.items()
            if not any(
                cur_url == url and cur_meta["status_code"] == meta["status_code"]
                for (_ch, _cp, cur_url), cur_meta in current.http.items()
            )
        )
        return result


def _looks_like_ip(value: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
