"""Compare three snapshot layouts on identical SQLite-backed virtual files."""

import argparse
import hashlib
import json
import math
import platform
import random
import resource
import shutil
import sqlite3
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from agent_rewind.cas_store import WorkspaceStore


def stats(samples):
    return {
        str(p): round(sorted(samples)[math.ceil(len(samples) * p / 100) - 1], 3)
        for p in (50, 95, 99)
    }


def run(a):
    rng = random.Random(a.seed)
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "workspace.db"
        s = WorkspaceStore(db=db, chunk_size=a.size if a.mode == "file" else 4096)
        q = s.q
        q("CREATE TABLE copies(n INTEGER,p TEXT,data BLOB, PRIMARY KEY(n,p))")
        q("CREATE TABLE flat(n INTEGER,p TEXT,id TEXT,PRIMARY KEY(n,p))")
        unique = max(1, round(a.files * (1 - a.duplicates)))

        def original(i):
            return hashlib.shake_256(str(i % unique).encode()).digest(a.size)

        with s.transaction():
            for i in range(a.files):
                s.write_file(str(i), original(i))

        def save(n):
            with s.transaction():
                if a.mode == "copy":
                    s.conn.executemany(
                        "INSERT INTO copies VALUES(?,?,?)",
                        ((n, p, s._read(h)) for p, h in q("SELECT path,id FROM live")),
                    )
                elif a.mode == "file":
                    q("INSERT INTO flat SELECT ?,path,id FROM live", (n,))
                else:
                    s.take_snapshot(str(n))

        def diff(n):
            if a.mode == "tree":
                return len(
                    s.diff_snapshots(f"snap-{n:03}", f"snap-{n + 1:03}").modified
                )
            table, col = ("copies", "data") if a.mode == "copy" else ("flat", "id")
            return q(
                f"SELECT count(*) FROM {table} a JOIN {table} b USING(p) WHERE a.n=? AND b.n=? AND a.{col}!=b.{col}",
                (n - 1, n),
            ).fetchone()[0]

        def restore():
            if a.mode == "tree":
                s.rewind_to("snap-001")
                return
            with s.transaction():
                if a.mode == "copy":
                    for p, data in q("SELECT p,data FROM copies WHERE n=0"):
                        s.write_file(p, data, "recovery")
                else:
                    for p, h in q("SELECT p,id FROM flat WHERE n=0"):
                        s._change(p, h, len(s._read(h)), "recovery")

        def write(items):
            with s.transaction():
                for i in items:
                    p = str(i)
                    b = s.read_file(p)
                    s.write_file(p, bytes([b[0] ^ 1]) + b[1:])

        save(0)
        times = {"snapshot": [], "diff": [], "restore": [], "update": []}

        def measure(name, f, *args):
            start = time.perf_counter_ns()
            value = f(*args)
            times[name].append((time.perf_counter_ns() - start) / 1e6)
            return value

        count = max(1, round(a.files * a.change))
        with ThreadPoolExecutor(a.writers) as pool:

            def update(ids):
                list(pool.map(write, [ids[i :: a.writers] for i in range(a.writers)]))

            for n in range(1, a.rounds + 1):
                measure("update", update, rng.sample(range(a.files), count))
                measure("snapshot", save, n)
                if measure("diff", diff, n) != count:
                    raise ValueError("diff mismatch")
        q("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        size = db.stat().st_size
        ratio = s.dedup_ratio()
        for _ in range(a.restores):
            s.write_file("0", b"incident")
            measure("restore", restore)
            with s.transaction():
                if q("SELECT count(*) FROM live").fetchone()[0] != a.files or any(
                    s._read(h) != original(int(p))
                    for p, h in q("SELECT path,id FROM live")
                ):
                    raise ValueError("restore mismatch")
        s.close()
        return dict(
            config=vars(a),
            python=platform.python_version(),
            os=platform.system(),
            arch=platform.machine(),
            sqlite=sqlite3.sqlite_version,
            db_bytes=size,
            live_dedup=ratio,
            peak_mib=round(
                resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                / (1048576 if sys.platform == "darwin" else 1024),
                1,
            ),
            ms={k: stats(v) for k, v in times.items()},
            samples_ms=times,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["copy", "file", "tree"])
    for key, val in dict(
        files=1000,
        size=10000,
        rounds=10,
        restores=3,
        change=0.01,
        duplicates=0.5,
        writers=1,
        seed=42,
    ).items():
        parser.add_argument("--" + key, type=type(val), default=val)
    args = parser.parse_args()
    if (
        min(args.files, args.size, args.rounds, args.restores, args.writers) < 1
        or not 0 < args.change <= 1
        or not 0 <= args.duplicates <= 1
    ):
        parser.error("invalid workload")
    if (
        args.mode == "copy"
        and args.files * args.size * (args.rounds + 3)
        > shutil.disk_usage(tempfile.gettempdir()).free * 0.6
    ):
        parser.error("insufficient space for full copies")
    print(json.dumps(run(args)))
