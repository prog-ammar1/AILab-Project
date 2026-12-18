import json
import logging
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from core.event_schema import NormalizedEvent

logger = logging.getLogger(__name__)


class EventBus:
    def __init__(self, database_path: str | Path):
        self.database_path = str(database_path)
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(
            self.database_path, check_same_thread=False
        )
        self._lock = threading.RLock()
        self._event_listeners: list[Callable[[NormalizedEvent], None]] = []
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA busy_timeout = 5000")
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.execute("PRAGMA journal_mode = WAL")
        self._initialize()

    def _initialize(self) -> None:
        self._connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                kind TEXT NOT NULL,
                user TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS events_time_kind
                ON events(timestamp, kind);
            CREATE TABLE IF NOT EXISTS episodes (
                episode_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                user TEXT NOT NULL,
                dest_host TEXT NOT NULL,
                risk_tier TEXT NOT NULL,
                action TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS episodes_time
                ON episodes(timestamp);
            CREATE TABLE IF NOT EXISTS processed_events (
                event_id TEXT PRIMARY KEY,
                processed_at TEXT NOT NULL,
                outcome TEXT NOT NULL,
                FOREIGN KEY(event_id) REFERENCES events(event_id)
            );
            CREATE TABLE IF NOT EXISTS content_fingerprints (
                file_path TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                PRIMARY KEY(file_path, fingerprint)
            );
            CREATE INDEX IF NOT EXISTS content_fingerprints_value
                ON content_fingerprints(fingerprint);
            CREATE TABLE IF NOT EXISTS file_digests (
                file_path TEXT PRIMARY KEY,
                digest TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS file_digests_value
                ON file_digests(digest);
            CREATE TABLE IF NOT EXISTS endpoints (
                endpoint_ip TEXT PRIMARY KEY,
                display_name TEXT NOT NULL DEFAULT '',
                last_seen TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS agent_files (
                endpoint_ip TEXT NOT NULL,
                root_path TEXT NOT NULL,
                file_path TEXT NOT NULL,
                size INTEGER NOT NULL,
                digest TEXT,
                PRIMARY KEY(endpoint_ip, root_path, file_path)
            );
            CREATE INDEX IF NOT EXISTS agent_files_digest
                ON agent_files(digest);
            CREATE TABLE IF NOT EXISTS agent_file_fingerprints (
                endpoint_ip TEXT NOT NULL,
                root_path TEXT NOT NULL,
                file_path TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                PRIMARY KEY(endpoint_ip, root_path, file_path, fingerprint)
            );
            CREATE INDEX IF NOT EXISTS agent_file_fingerprints_value
                ON agent_file_fingerprints(fingerprint);
            CREATE TABLE IF NOT EXISTS copy_relationships (
                copy_path TEXT NOT NULL,
                source_path TEXT NOT NULL,
                detected_at TEXT NOT NULL,
                PRIMARY KEY(copy_path, source_path)
            );
            CREATE INDEX IF NOT EXISTS copy_relationships_source
                ON copy_relationships(source_path);
            CREATE TRIGGER IF NOT EXISTS events_no_update
            BEFORE UPDATE ON events BEGIN
                SELECT RAISE(ABORT, 'events are append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS events_no_delete
            BEFORE DELETE ON events BEGIN
                SELECT RAISE(ABORT, 'events are append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS episodes_no_update
            BEFORE UPDATE ON episodes BEGIN
                SELECT RAISE(ABORT, 'episodes are append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS episodes_no_delete
            BEFORE DELETE ON episodes BEGIN
                SELECT RAISE(ABORT, 'episodes are append-only');
            END;
            """
        )
        self._connection.commit()

    def append_event(self, event: NormalizedEvent) -> None:
        with self._lock:
            self._connection.execute(
                "INSERT INTO events(event_id, timestamp, kind, user, payload) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    event.event_id,
                    event.timestamp.isoformat(),
                    event.kind.value,
                    event.user,
                    event.model_dump_json(),
                ),
            )
            self._connection.commit()
            listeners = tuple(self._event_listeners)
        for listener in listeners:
            try:
                listener(event)
            except Exception:
                logger.exception("An event listener failed for %s", event.event_id)

    def add_event_listener(
        self, listener: Callable[[NormalizedEvent], None]
    ) -> None:
        with self._lock:
            self._event_listeners.append(listener)

    def append_remote_event(
        self, event: NormalizedEvent, endpoint_ip: str
    ) -> tuple[NormalizedEvent, bool]:
        remote_event = event.model_copy(update={"endpoint_ip": endpoint_ip})
        with self._lock:
            cursor = self._connection.execute(
                "INSERT OR IGNORE INTO events(event_id, timestamp, kind, user, payload) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    remote_event.event_id,
                    remote_event.timestamp.isoformat(),
                    remote_event.kind.value,
                    remote_event.user,
                    remote_event.model_dump_json(),
                ),
            )
            self._connection.commit()
        return remote_event, bool(cursor.rowcount)

    def touch_endpoint(self, endpoint_ip: str) -> None:
        with self._lock:
            self._connection.execute(
                "INSERT INTO endpoints(endpoint_ip, display_name, last_seen) "
                "VALUES (?, '', ?) "
                "ON CONFLICT(endpoint_ip) DO UPDATE SET last_seen = excluded.last_seen",
                (endpoint_ip, datetime.now(timezone.utc).isoformat()),
            )
            self._connection.commit()

    def set_endpoint_name(self, endpoint_ip: str, display_name: str) -> None:
        with self._lock:
            cursor = self._connection.execute(
                "UPDATE endpoints SET display_name = ? WHERE endpoint_ip = ?",
                (display_name, endpoint_ip),
            )
            if cursor.rowcount == 0:
                raise KeyError(endpoint_ip)
            self._connection.commit()

    def list_endpoints(self) -> list[dict[str, str]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT endpoint_ip, display_name, last_seen FROM endpoints "
                "ORDER BY endpoint_ip"
            ).fetchall()
        return [dict(row) for row in rows]

    def replace_agent_inventory(
        self,
        endpoint_ip: str,
        root_path: str,
        files: list[dict[str, Any]],
    ) -> None:
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                self._connection.execute(
                    "DELETE FROM agent_file_fingerprints "
                    "WHERE endpoint_ip = ? AND root_path = ?",
                    (endpoint_ip, root_path),
                )
                self._connection.execute(
                    "DELETE FROM agent_files WHERE endpoint_ip = ? AND root_path = ?",
                    (endpoint_ip, root_path),
                )
                self._connection.executemany(
                    "INSERT INTO agent_files"
                    "(endpoint_ip, root_path, file_path, size, digest) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        (
                            endpoint_ip,
                            root_path,
                            item["file_path"],
                            item["size"],
                            item.get("digest"),
                        )
                        for item in files
                    ),
                )
                self._connection.executemany(
                    "INSERT INTO agent_file_fingerprints"
                    "(endpoint_ip, root_path, file_path, fingerprint) "
                    "VALUES (?, ?, ?, ?)",
                    (
                        (endpoint_ip, root_path, item["file_path"], fingerprint)
                        for item in files
                        for fingerprint in item.get("fingerprints", [])
                    ),
                )
                self._connection.commit()
            except sqlite3.Error:
                self._connection.rollback()
                raise

    def agent_file_records(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT f.endpoint_ip, e.display_name, f.root_path, "
                "f.file_path, f.size FROM agent_files f "
                "JOIN endpoints e USING(endpoint_ip) "
                "ORDER BY f.endpoint_ip, f.root_path, f.file_path"
            ).fetchall()
        return [dict(row) for row in rows]

    def protected_fingerprint_records(self) -> list[dict[str, Any]]:
        records: dict[str, dict[str, Any]] = {}
        for file_path in self.content_index_paths():
            with self._lock:
                digest_row = self._connection.execute(
                    "SELECT digest FROM file_digests WHERE file_path = ?",
                    (file_path,),
                ).fetchone()
                fingerprint_rows = self._connection.execute(
                    "SELECT fingerprint FROM content_fingerprints "
                    "WHERE file_path = ?",
                    (file_path,),
                ).fetchall()
            records[file_path] = {
                "file_path": file_path,
                "digest": digest_row["digest"] if digest_row else None,
                "fingerprints": [
                    row["fingerprint"] for row in fingerprint_rows
                ],
            }
        return list(records.values())

    def find_agent_digest_matches(
        self, digests: set[str]
    ) -> list[tuple[str, str]]:
        if not digests:
            return []
        matches: set[tuple[str, str]] = set()
        values = list(digests)
        with self._lock:
            for offset in range(0, len(values), 500):
                batch = values[offset : offset + 500]
                placeholders = ",".join("?" for _ in batch)
                rows = self._connection.execute(
                    "SELECT DISTINCT endpoint_ip, file_path FROM agent_files "
                    f"WHERE digest IN ({placeholders})",
                    batch,
                ).fetchall()
                matches.update(
                    (row["endpoint_ip"], row["file_path"]) for row in rows
                )
        return sorted(matches)

    def find_agent_content_fingerprint_matches(
        self, fingerprints: set[str]
    ) -> dict[tuple[str, str], int]:
        if not fingerprints:
            return {}
        counts: dict[tuple[str, str], int] = {}
        values = list(fingerprints)
        with self._lock:
            for offset in range(0, len(values), 500):
                batch = values[offset : offset + 500]
                placeholders = ",".join("?" for _ in batch)
                rows = self._connection.execute(
                    "SELECT endpoint_ip, file_path, COUNT(*) AS match_count "
                    "FROM agent_file_fingerprints "
                    f"WHERE fingerprint IN ({placeholders}) "
                    "GROUP BY endpoint_ip, file_path",
                    batch,
                ).fetchall()
                for row in rows:
                    key = (row["endpoint_ip"], row["file_path"])
                    counts[key] = counts.get(key, 0) + row["match_count"]
        return counts

    def content_index_records(self, directory: str | Path) -> list[dict[str, Any]]:
        root = Path(directory).resolve()
        records: list[dict[str, Any]] = []
        for file_path in self.content_index_paths():
            path = Path(file_path)
            try:
                if not path.is_relative_to(root) or not path.is_file():
                    continue
                size = path.stat().st_size
            except OSError:
                continue
            with self._lock:
                digest_row = self._connection.execute(
                    "SELECT digest FROM file_digests WHERE file_path = ?",
                    (file_path,),
                ).fetchone()
                fingerprint_rows = self._connection.execute(
                    "SELECT fingerprint FROM content_fingerprints WHERE file_path = ?",
                    (file_path,),
                ).fetchall()
            records.append(
                {
                    "file_path": file_path,
                    "size": size,
                    "digest": digest_row["digest"] if digest_row else None,
                    "fingerprints": [
                        row["fingerprint"] for row in fingerprint_rows
                    ],
                }
            )
        return records

    def replace_content_fingerprints(
        self,
        file_path: str,
        fingerprints: set[str],
        *,
        digest: str | None = None,
    ) -> None:
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                self._connection.execute(
                    "DELETE FROM content_fingerprints WHERE file_path = ?",
                    (file_path,),
                )
                self._connection.execute(
                    "DELETE FROM file_digests WHERE file_path = ?",
                    (file_path,),
                )
                if fingerprints:
                    self._connection.executemany(
                        "INSERT INTO content_fingerprints(file_path, fingerprint) "
                        "VALUES (?, ?)",
                        ((file_path, fingerprint) for fingerprint in fingerprints),
                    )
                if digest:
                    self._connection.execute(
                        "INSERT INTO file_digests(file_path, digest) VALUES (?, ?)",
                        (file_path, digest),
                    )
                self._connection.commit()
            except sqlite3.Error:
                self._connection.rollback()
                raise

    def remove_content_fingerprints(self, file_path: str) -> None:
        self.replace_content_fingerprints(file_path, set())

    def content_index_paths(self) -> list[str]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT file_path FROM content_fingerprints "
                "UNION SELECT file_path FROM file_digests"
            ).fetchall()
        return [row["file_path"] for row in rows]

    def find_duplicate_file_paths(
        self,
        *,
        digest: str | None,
        fingerprints: set[str],
        exclude_paths: set[str] | None = None,
        minimum_matching_fingerprints: int = 8,
    ) -> dict[str, int]:
        if minimum_matching_fingerprints < 1:
            raise ValueError("minimum_matching_fingerprints must be positive")
        excluded = exclude_paths or set()
        matches: dict[str, int] = {}
        text_counts: dict[str, int] = {}
        with self._lock:
            if digest:
                rows = self._connection.execute(
                    "SELECT file_path FROM file_digests WHERE digest = ?",
                    (digest,),
                ).fetchall()
                matches.update(
                    (row["file_path"], 0)
                    for row in rows
                    if row["file_path"] not in excluded
                )
            values = list(fingerprints)
            for offset in range(0, len(values), 500):
                batch = values[offset : offset + 500]
                placeholders = ",".join("?" for _ in batch)
                rows = self._connection.execute(
                    "SELECT file_path, COUNT(*) AS match_count "
                    "FROM content_fingerprints "
                    f"WHERE fingerprint IN ({placeholders}) "
                    "GROUP BY file_path",
                    batch,
                ).fetchall()
                for row in rows:
                    file_path = row["file_path"]
                    if file_path not in excluded and file_path not in matches:
                        text_counts[file_path] = (
                            text_counts.get(file_path, 0) + row["match_count"]
                        )
        matches.update(
            (file_path, count)
            for file_path, count in text_counts.items()
            if count >= minimum_matching_fingerprints
        )
        return matches

    def find_file_digest_matches(self, digests: set[str]) -> list[str]:
        if not digests:
            return []
        matches: set[str] = set()
        values = list(digests)
        with self._lock:
            for offset in range(0, len(values), 500):
                batch = values[offset : offset + 500]
                placeholders = ",".join("?" for _ in batch)
                rows = self._connection.execute(
                    "SELECT file_path FROM file_digests "
                    f"WHERE digest IN ({placeholders})",
                    batch,
                ).fetchall()
                matches.update(row["file_path"] for row in rows)
        return sorted(matches)

    def add_copy_relationships(
        self, copy_path: str, source_paths: list[str]
    ) -> list[str]:
        added: list[str] = []
        with self._lock:
            timestamp = datetime.now(timezone.utc).isoformat()
            for source_path in source_paths:
                cursor = self._connection.execute(
                    "INSERT OR IGNORE INTO copy_relationships"
                    "(copy_path, source_path, detected_at) VALUES (?, ?, ?)",
                    (copy_path, source_path, timestamp),
                )
                if cursor.rowcount:
                    added.append(source_path)
            self._connection.commit()
        return added

    def copy_sources(self, copy_path: str) -> list[str]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT source_path FROM copy_relationships "
                "WHERE copy_path = ? ORDER BY source_path",
                (copy_path,),
            ).fetchall()
        return [row["source_path"] for row in rows]

    def move_copy_relationships(self, old_path: str, new_path: str) -> list[str]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT source_path FROM copy_relationships WHERE copy_path = ?",
                (old_path,),
            ).fetchall()
            sources = [row["source_path"] for row in rows]
            if sources:
                timestamp = datetime.now(timezone.utc).isoformat()
                self._connection.executemany(
                    "INSERT OR IGNORE INTO copy_relationships"
                    "(copy_path, source_path, detected_at) VALUES (?, ?, ?)",
                    ((new_path, source, timestamp) for source in sources),
                )
                self._connection.execute(
                    "DELETE FROM copy_relationships WHERE copy_path = ?",
                    (old_path,),
                )
                self._connection.commit()
        return sources

    def rename_copy_source_references(self, old_path: str, new_path: str) -> None:
        with self._lock:
            rows = self._connection.execute(
                "SELECT copy_path FROM copy_relationships WHERE source_path = ?",
                (old_path,),
            ).fetchall()
            copy_paths = [row["copy_path"] for row in rows]
            if copy_paths:
                timestamp = datetime.now(timezone.utc).isoformat()
                self._connection.executemany(
                    "INSERT OR IGNORE INTO copy_relationships"
                    "(copy_path, source_path, detected_at) VALUES (?, ?, ?)",
                    ((copy_path, new_path, timestamp) for copy_path in copy_paths),
                )
                self._connection.execute(
                    "DELETE FROM copy_relationships WHERE source_path = ?",
                    (old_path,),
                )
                self._connection.commit()

    def remove_copy_relationships(self, copy_path: str) -> None:
        with self._lock:
            self._connection.execute(
                "DELETE FROM copy_relationships WHERE copy_path = ?",
                (copy_path,),
            )
            self._connection.commit()

    def find_content_fingerprint_matches(
        self, fingerprints: set[str]
    ) -> dict[str, int]:
        if not fingerprints:
            return {}
        counts: dict[str, int] = {}
        values = list(fingerprints)
        with self._lock:
            for offset in range(0, len(values), 500):
                batch = values[offset : offset + 500]
                placeholders = ",".join("?" for _ in batch)
                rows = self._connection.execute(
                    "SELECT file_path, COUNT(*) AS match_count "
                    "FROM content_fingerprints "
                    f"WHERE fingerprint IN ({placeholders}) "
                    "GROUP BY file_path",
                    batch,
                ).fetchall()
                for row in rows:
                    file_path = row["file_path"]
                    counts[file_path] = counts.get(file_path, 0) + row["match_count"]
        return counts

    def events_since(
        self,
        since: datetime,
        *,
        kind: str | None = None,
        user: str | None = None,
    ) -> list[NormalizedEvent]:
        clauses = ["timestamp >= ?"]
        values: list[str] = [since.astimezone(timezone.utc).isoformat()]
        if kind is not None:
            clauses.append("kind = ?")
            values.append(kind)
        if user is not None:
            clauses.append("user = ?")
            values.append(user)
        query = (
            "SELECT payload FROM events WHERE "
            + " AND ".join(clauses)
            + " ORDER BY timestamp ASC"
        )
        with self._lock:
            rows = self._connection.execute(query, values).fetchall()
        return [NormalizedEvent.model_validate_json(row["payload"]) for row in rows]

    def all_events(self, *, user: str | None = None) -> list[NormalizedEvent]:
        with self._lock:
            if user is None:
                rows = self._connection.execute(
                    "SELECT payload FROM events ORDER BY timestamp ASC"
                ).fetchall()
            else:
                rows = self._connection.execute(
                    "SELECT payload FROM events WHERE user = ? ORDER BY timestamp ASC",
                    (user,),
                ).fetchall()
        return [NormalizedEvent.model_validate_json(row["payload"]) for row in rows]

    def recent_events(
        self, *, limit: int = 50, offset: int = 0
    ) -> list[NormalizedEvent]:
        if limit < 1:
            raise ValueError("limit must be positive")
        if offset < 0:
            raise ValueError("offset must not be negative")
        with self._lock:
            rows = self._connection.execute(
                "SELECT payload FROM events ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [
            NormalizedEvent.model_validate_json(row["payload"])
            for row in reversed(rows)
        ]

    def dashboard_metrics(self) -> dict[str, Any]:
        with self._lock:
            event_rows = self._connection.execute(
                "SELECT kind, COUNT(*) AS count FROM events GROUP BY kind"
            ).fetchall()
            episode_rows = self._connection.execute(
                "SELECT risk_tier, COUNT(*) AS count FROM episodes "
                "GROUP BY risk_tier"
            ).fetchall()
            episode_totals = self._connection.execute(
                "SELECT COUNT(*) AS total, "
                "SUM(CASE WHEN action != 'log_only' THEN 1 ELSE 0 END) AS alerts "
                "FROM episodes"
            ).fetchone()
        return {
            "events": {row["kind"]: row["count"] for row in event_rows},
            "episodes": {
                row["risk_tier"]: row["count"] for row in episode_rows
            },
            "episode_count": episode_totals["total"],
            "alert_count": episode_totals["alerts"] or 0,
        }

    def pending_network_events(
        self, *, limit: int = 100, grace_seconds: float = 5
    ) -> list[NormalizedEvent]:
        if grace_seconds < 0:
            raise ValueError("grace_seconds must not be negative")
        ready_before = (
            datetime.now(timezone.utc) - timedelta(seconds=grace_seconds)
        ).isoformat()
        with self._lock:
            rows = self._connection.execute(
                "SELECT events.payload FROM events "
                "LEFT JOIN processed_events USING(event_id) "
                "WHERE events.kind = 'network' AND processed_events.event_id IS NULL "
                "AND events.timestamp <= ? "
                "ORDER BY events.timestamp ASC LIMIT ?",
                (ready_before, limit),
            ).fetchall()
        return [NormalizedEvent.model_validate_json(row["payload"]) for row in rows]

    def mark_event_processed(self, event_id: str, outcome: str) -> None:
        with self._lock:
            self._connection.execute(
                "INSERT INTO processed_events(event_id, processed_at, outcome) "
                "VALUES (?, ?, ?)",
                (event_id, datetime.now(timezone.utc).isoformat(), outcome),
            )
            self._connection.commit()

    def append_episode(self, episode: dict[str, Any]) -> None:
        with self._lock:
            self._connection.execute(
                "INSERT INTO episodes"
                "(episode_id, timestamp, user, dest_host, risk_tier, action, payload) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    episode["episode_id"],
                    episode["timestamp"],
                    episode["user"],
                    episode["dest_host"],
                    episode["risk_tier"],
                    episode["action"],
                    json.dumps(episode, sort_keys=True),
                ),
            )
            self._connection.commit()

    def list_episodes(self, *, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT payload FROM episodes ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._connection.close()


def default_database_path() -> Path:
    from os import environ

    configured = environ.get("INSIDER_DB_PATH")
    return Path(configured) if configured else Path("storage") / "episodes.db"


