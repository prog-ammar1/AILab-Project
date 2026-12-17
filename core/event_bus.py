import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from core.event_schema import NormalizedEvent


class EventBus:
    def __init__(self, database_path: str | Path):
        self.database_path = str(database_path)
        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(
            self.database_path, check_same_thread=False
        )
        self._lock = threading.RLock()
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

    def replace_content_fingerprints(
        self, file_path: str, fingerprints: set[str]
    ) -> None:
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                self._connection.execute(
                    "DELETE FROM content_fingerprints WHERE file_path = ?",
                    (file_path,),
                )
                if fingerprints:
                    self._connection.executemany(
                        "INSERT INTO content_fingerprints(file_path, fingerprint) "
                        "VALUES (?, ?)",
                        ((file_path, fingerprint) for fingerprint in fingerprints),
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
                "SELECT DISTINCT file_path FROM content_fingerprints"
            ).fetchall()
        return [row["file_path"] for row in rows]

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

    def recent_events(self, *, limit: int = 50) -> list[NormalizedEvent]:
        if limit < 1:
            raise ValueError("limit must be positive")
        with self._lock:
            rows = self._connection.execute(
                "SELECT payload FROM events ORDER BY timestamp DESC LIMIT ?",
                (limit,),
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


