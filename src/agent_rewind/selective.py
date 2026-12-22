"""Demonstrate a restart between conflicting edits and selective recovery."""

from pathlib import Path
from tempfile import TemporaryDirectory

from .cas_store import WorkspaceStore


def demo() -> None:
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "demo.db"
        store = WorkspaceStore(
            {"auth.py": b"original", "config.json": b"{}", "README.md": b"old"}, db=db
        )
        baseline = store.take_snapshot("before turn")
        store.delete_file("auth.py")
        store.write_file("config.json", b"agent edit")
        store.write_file("config.json", b"developer edit", "developer")
        store.write_file("README.md", b"new docs", "developer")
        store.close()
        reopened = WorkspaceStore(db=db)
        restored, conflicts = reopened.selective_rewind(baseline.snapshot_id)
        print("Restored", restored)
        print("Conflicts left for review", conflicts)
        for path, data in sorted(reopened.snapshot_files().items()):
            print(path, data.decode())
        reopened.close()
