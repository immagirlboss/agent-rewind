"""Transactional virtual workspace with immutable content-addressed objects."""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import threading
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .models import SnapshotDiff, SnapshotManifest


class ImmutabilityError(PermissionError):
    """Raised when an operation attempts to modify or delete a WORM-locked snapshot."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def shannon_entropy(data: bytes) -> float:
    """Computes Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


CHUNK = 4096


def bucket(path: str) -> str:
    return sha256_bytes(path.encode())[:3]


def encode(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(kind: str, data: bytes) -> str:
    return sha256_bytes(kind.encode() + b"\0" + data)


def compute_merkle_root(entries: dict[str, str]) -> str:
    groups: dict[str, dict[str, str]] = {}
    for p, h in entries.items():
        groups.setdefault(bucket(p), {})[p] = h
    return digest(
        "root", encode({k: digest("leaf", encode(v)) for k, v in groups.items()})
    )


class IntegrityError(ValueError):
    pass


class WorkspaceStore:
    def __init__(
        self,
        initial_files: dict[str, bytes] | None = None,
        *,
        db: str | Path = ":memory:",
        chunk_size: int = CHUNK,
    ):
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(
            db, timeout=30, isolation_level=None, check_same_thread=False
        )
        self.q = self.conn.execute
        self.q("PRAGMA journal_mode=WAL").fetchone()
        self.q("PRAGMA synchronous=FULL")
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS objects(id TEXT PRIMARY KEY,kind TEXT,data BLOB);
        CREATE TABLE IF NOT EXISTS live(path TEXT PRIMARY KEY,part TEXT,id TEXT,size INTEGER);
        CREATE INDEX IF NOT EXISTS parts ON live(part);
        CREATE TABLE IF NOT EXISTS dirty(part TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS head(part TEXT PRIMARY KEY,id TEXT);
        CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,actor TEXT,op TEXT,path TEXT,id TEXT);
        CREATE TABLE IF NOT EXISTS snapshots(n INTEGER PRIMARY KEY,label TEXT,root TEXT,clean INTEGER,seq INTEGER,seal TEXT);
        CREATE TABLE IF NOT EXISTS settings(chunk INTEGER);
        """)
        if chunk_size <= 0:
            raise ValueError("chunk size must be positive")
        with self.transaction():
            if not self.q("SELECT 1 FROM settings").fetchone():
                self.q("INSERT INTO settings VALUES(?)", (chunk_size,))
            self.chunk_size = self.q("SELECT chunk FROM settings").fetchone()[0]
            for table in ("objects", "snapshots", "audit"):
                for op in ("UPDATE", "DELETE"):
                    self.q(f"""CREATE TRIGGER IF NOT EXISTS lock_{table}_{op} BEFORE {op} ON {table}
                    BEGIN SELECT RAISE(ABORT,'append only'); END""")
            if initial_files:
                if self.sequence():
                    raise ValueError("cannot reseed existing store")
                for p, data in initial_files.items():
                    self.write_file(p, data, "seed")

    def close(self) -> None:
        self.conn.close()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self._lock:
            nested = self.conn.in_transaction
            self.q("SAVEPOINT nested" if nested else "BEGIN IMMEDIATE")
            try:
                yield
                self.q("RELEASE nested" if nested else "COMMIT")
            except BaseException:
                if self.conn.in_transaction:
                    if nested:
                        self.q("ROLLBACK TO nested")
                        self.q("RELEASE nested")
                    else:
                        self.conn.rollback()
                raise

    def _put(self, kind: str, data: bytes) -> str:
        h = digest(kind, data)
        self.q("INSERT OR IGNORE INTO objects VALUES(?,?,?)", (h, kind, data))
        return h

    def _get(self, kind: str, h: str) -> bytes:
        row = self.q(
            "SELECT data FROM objects WHERE id=? AND kind=?", (h, kind)
        ).fetchone()
        if not row or not isinstance(row[0], bytes) or digest(kind, row[0]) != h:
            raise IntegrityError(f"Invalid {kind} {h}")
        return row[0]

    def _read(self, h: str) -> bytes:
        chunks = json.loads(self._get("file", h))
        return b"".join(self._get("chunk", c) for c in chunks)

    def sequence(self) -> int:
        with self._lock:
            return self.q("SELECT coalesce(max(seq),0) FROM audit").fetchone()[0]

    def events(self, after: int) -> list[tuple[str, str, str]]:
        with self._lock:
            return self.q(
                "SELECT actor,op,path FROM audit WHERE seq>? ORDER BY seq", (after,)
            ).fetchall()

    def _change(self, path: str, h: str | None, size: int, actor: str) -> None:
        part = bucket(path)
        if h is None:
            self.q("DELETE FROM live WHERE path=?", (path,))
        else:
            self.q("INSERT OR REPLACE INTO live VALUES(?,?,?,?)", (path, part, h, size))
        self.q("INSERT OR IGNORE INTO dirty VALUES(?)", (part,))
        self.q(
            "INSERT INTO audit(actor,op,path,id) VALUES(?,?,?,?)",
            (actor, "delete_file" if h is None else "write_file", path, h),
        )

    def write_file(self, path: str, content: bytes, actor: str = "agent") -> str:
        with self.transaction():
            k = self.chunk_size
            h = self._put(
                "file",
                encode(
                    [
                        self._put("chunk", content[i : i + k])
                        for i in range(0, len(content), k)
                    ]
                ),
            )
            self._change(path, h, len(content), actor)
            return h

    def delete_file(self, path: str, actor: str = "agent") -> None:
        with self.transaction():
            self._change(path, None, 0, actor)

    def read_file(self, path: str) -> bytes | None:
        with self.transaction():
            row = self.q("SELECT id FROM live WHERE path=?", (path,)).fetchone()
            return self._read(row[0]) if row else None

    def snapshot_files(self) -> dict[str, bytes]:
        with self.transaction():
            return {p: self._read(h) for p, h in self.q("SELECT path,id FROM live")}

    def current_merkle_root(self) -> str:
        with self.transaction():
            for (part,) in self.q("SELECT part FROM dirty").fetchall():
                entries = dict(self.q("SELECT path,id FROM live WHERE part=?", (part,)))
                if entries:
                    self.q(
                        "INSERT OR REPLACE INTO head VALUES(?,?)",
                        (part, self._put("leaf", encode(entries))),
                    )
                else:
                    self.q("DELETE FROM head WHERE part=?", (part,))
            self.q("DELETE FROM dirty")
            return self._put("root", encode(dict(self.q("SELECT part,id FROM head"))))

    def _entries(self, root: str) -> dict[str, str]:
        with self._lock:
            return {
                p: h
                for leaf in json.loads(self._get("root", root)).values()
                for p, h in json.loads(self._get("leaf", leaf)).items()
            }

    def take_snapshot(
        self, label: str, clean_verified: bool = True
    ) -> SnapshotManifest:
        with self.transaction():
            n = self.q("SELECT coalesce(max(n),0)+1 FROM snapshots").fetchone()[0]
            fields = (
                n,
                label,
                self.current_merkle_root(),
                int(clean_verified),
                self.sequence(),
            )
            self.q(
                "INSERT INTO snapshots VALUES(?,?,?,?,?,?)",
                (*fields, digest("manifest", encode(fields))),
            )
            return self.get_snapshot(f"snap-{n:03}")

    def get_snapshot(self, snapshot_id: str) -> SnapshotManifest:
        with self._lock:
            n = int(snapshot_id.removeprefix("snap-"))
            row = self.q("SELECT * FROM snapshots WHERE n=?", (n,)).fetchone()
            if not row or snapshot_id != f"snap-{n:03}":
                raise KeyError(snapshot_id)
            if digest("manifest", encode(row[:-1])) != row[-1]:
                raise IntegrityError("Invalid manifest")
            return SnapshotManifest(
                snapshot_id,
                f"snap-{n - 1:03}" if n > 1 else None,
                row[1],
                lambda: self._entries(row[2]),
                row[2],
                True,
                bool(row[3]),
            )

    def attempt_delete_snapshot(self, snapshot_id: str) -> None:
        self.get_snapshot(snapshot_id)
        raise ImmutabilityError(snapshot_id)

    def diff_snapshots(self, from_id: str, to_id: str) -> SnapshotDiff:
        with self.transaction():
            a, b = [
                json.loads(self._get("root", self.get_snapshot(i).merkle_root))
                for i in (from_id, to_id)
            ]
            changed = {k for k in a.keys() | b.keys() if a.get(k) != b.get(k)}
            x, y = [
                {
                    p: h
                    for k in changed
                    if k in tree
                    for p, h in json.loads(self._get("leaf", tree[k])).items()
                }
                for tree in (a, b)
            ]
            added = sorted(y.keys() - x.keys())
            deleted = sorted(x.keys() - y.keys())
            modified = sorted(p for p in x.keys() & y.keys() if x[p] != y[p])
            size = sum(
                len(self._read(y.get(p) or x[p])) for p in added + modified + deleted
            )
            return SnapshotDiff(from_id, to_id, added, modified, deleted, size)

    def _target(self, snapshot_id: str) -> tuple[dict[str, str], str]:
        snap = self.get_snapshot(snapshot_id)
        entries = dict(snap.entries)
        if compute_merkle_root(entries) != snap.merkle_root:
            raise IntegrityError("Root mismatch")
        return entries, snap.merkle_root

    def rewind_to(self, snapshot_id: str) -> tuple[bool, str]:
        with self.transaction():
            entries, root = self._target(snapshot_id)
            sizes = {h: len(self._read(h)) for h in set(entries.values())}
            live = dict(self.q("SELECT path,id FROM live"))
            for p in live.keys() | entries.keys():
                if entries.get(p) != live.get(p):
                    self._change(
                        p,
                        entries.get(p),
                        sizes[entries[p]] if p in entries else 0,
                        "recovery",
                    )
            if (
                self.current_merkle_root() != root
                or dict(self.q("SELECT path,id FROM live")) != entries
            ):
                raise IntegrityError("Restore mismatch")
            return True, root

    def selective_rewind(
        self, snapshot_id: str, actor: str = "agent"
    ) -> tuple[list[str], list[str]]:
        """Skip every agent path touched by another writer since the checkpoint."""
        with self.transaction():
            entries, _ = self._target(snapshot_id)
            seq = self.q(
                "SELECT seq FROM snapshots WHERE n=?", (int(snapshot_id[5:]),)
            ).fetchone()[0]
            events = self.events(seq)
            mine = {p for a, _, p in events if a == actor}
            conflicts = mine & {p for a, _, p in events if a != actor}
            restored = sorted(mine - conflicts)
            for p in restored:
                h = entries.get(p)
                self._change(p, h, len(self._read(h)) if h else 0, "recovery")
            return restored, sorted(conflicts)

    def dedup_ratio(self) -> float:
        """Current logical bytes divided by distinct live chunk bytes."""
        with self.transaction():
            total = self.q("SELECT sum(size) FROM live").fetchone()[0]
            chunks = {
                c
                for (h,) in self.q("SELECT DISTINCT id FROM live")
                for c in json.loads(self._get("file", h))
            }
            return (
                round(total / sum(len(self._get("chunk", c)) for c in chunks), 2)
                if total
                else 1.0
            )
