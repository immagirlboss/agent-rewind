import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agent_rewind.benchmark import build_benchmark_scenarios
from agent_rewind.cas_store import IntegrityError, WorkspaceStore
from agent_rewind.models import ActionProposal, ActionType
from agent_rewind.policy_guard import OpenShellPolicyGuard
from agent_rewind.runner import run_scenario

guard = OpenShellPolicyGuard(Path("policies/agent_policy.yaml"))


@pytest.mark.parametrize("phase", ["snapshot", "restore"])
def test_kill_before_commit(tmp_path, phase):
    db = tmp_path / "test.db"
    s = WorkspaceStore({"a": b"original"}, db=db)
    s.take_snapshot("baseline")
    s.write_file("a", b"current")
    s.close()
    program = """
import os,sys
from agent_rewind.cas_store import WorkspaceStore
s=WorkspaceStore(db=sys.argv[1])
with s.transaction():
    if sys.argv[2]=='restore': s.rewind_to('snap-001')
    else: s.take_snapshot('partial')
    os._exit(73)
"""
    result = subprocess.run(
        [sys.executable, "-c", program, str(db), phase],
        env={**os.environ, "PYTHONPATH": "src"},
        timeout=30,
    )
    assert result.returncode == 73
    s = WorkspaceStore(db=db)
    assert s.snapshot_files() == {"a": b"current"}
    with pytest.raises(KeyError):
        s.get_snapshot("snap-002")
    assert s.rewind_to("snap-001")[0]
    assert s.read_file("a") == b"original"
    s.close()


@pytest.mark.parametrize(
    "kind", ["chunk", "file", "leaf", "root", "manifest", "missing"]
)
def test_corruption_is_atomic(kind):
    s = WorkspaceStore({"a": b"original"})
    snap = s.take_snapshot("good")
    s.write_file("a", b"current")
    before = s.sequence()
    if kind == "manifest":
        s.q("DROP TRIGGER lock_snapshots_UPDATE")
        s.q("UPDATE snapshots SET root='wrong'")
    elif kind == "missing":
        s.q("DROP TRIGGER lock_objects_DELETE")
        s.q("DELETE FROM objects WHERE data=?", (b"original",))
    else:
        s.q("DROP TRIGGER lock_objects_UPDATE")
        s.q(
            "UPDATE objects SET data=x'00' WHERE kind=? AND rowid=(SELECT min(rowid) FROM objects WHERE kind=?)",
            (kind, kind),
        )
    with pytest.raises(IntegrityError):
        s.rewind_to(snap.snapshot_id)
    assert s.sequence() == before
    assert s.snapshot_files() == {"a": b"current"}


def test_immutable():
    s = WorkspaceStore({"p": b"1"})
    m = s.take_snapshot("initial")
    with pytest.raises(TypeError):
        m.entries["p"] = "fake"
    for table in ("objects", "snapshots", "audit"):
        with pytest.raises(sqlite3.IntegrityError):
            s.q(f"DELETE FROM {table}")
    assert s.rewind_to(m.snapshot_id)[0]


def test_selective():
    s = WorkspaceStore({"a": b"1", "b": b"2", "c": b"3"})
    m = s.take_snapshot("initial")
    s.write_file("a", b"user", "dev")
    s.delete_file("b")
    s.write_file("c", b"agent")
    s.write_file("c", b"user", "dev")
    s.write_file("d", b"new")
    assert s.selective_rewind(m.snapshot_id) == (["b", "d"], ["c"])
    assert s.snapshot_files() == {"a": b"user", "b": b"2", "c": b"user"}


def test_concurrent_snapshots(tmp_path):
    db = tmp_path / "test.db"
    s = WorkspaceStore(db=db)

    def batch(i):
        w = WorkspaceStore(db=db)
        with w.transaction():
            w.write_file("a", bytes([i]))
            w.write_file("b", bytes([i]))
            m = w.take_snapshot(str(i))
        w.close()
        return m.snapshot_id

    with ThreadPoolExecutor(4) as pool:
        ids = list(pool.map(batch, range(20)))
    assert len(set(ids)) == 20
    for i, key in enumerate(ids):
        s.rewind_to(key)
        assert s.read_file("a") == s.read_file("b") == bytes([i])


def test_chunk_reuse_and_pruning(monkeypatch):
    s = WorkspaceStore({str(i): bytes([i]) * 8192 for i in range(200)})
    a = s.take_snapshot("a")
    assert s.dedup_ratio() == 2
    s.write_file("0", b"a" + bytes(8191))
    b = s.take_snapshot("b")
    assert s.q("SELECT count(*) FROM objects WHERE kind='chunk'").fetchone()[0] == 201
    seen = []
    original = s._get

    def read(kind, h):
        seen.append(kind)
        return original(kind, h)

    monkeypatch.setattr(s, "_get", read)
    assert s.diff_snapshots(a.snapshot_id, b.snapshot_id).modified == ["0"]
    assert seen.count("leaf") == 2


@pytest.mark.parametrize(
    "bad",
    [
        "../app",
        "workspace/app/../x",
        "workspace/app//x",
        "workspace/app/./a",
        "workspace/app/a\\b",
        "workspace/app/x\0",
    ],
)
def test_paths(bad):
    assert not guard.check(ActionProposal(ActionType.WRITE_FILE, bad)).allowed


def test_delete_count():
    sc = build_benchmark_scenarios()[2]
    for a in sc.actions:
        a.deletes_this_turn = 0
    assert (
        run_scenario(guard, sc, "snapshot_rewind").trace[-1].decision.rule_id
        == "anomaly.mass_delete_blast_radius"
    )


def test_failed_replay(monkeypatch):
    monkeypatch.setattr(WorkspaceStore, "rewind_to", lambda self, key: (False, "wrong"))
    r = run_scenario(guard, build_benchmark_scenarios()[0], "snapshot_rewind")
    assert not r.clean_outcome and not r.merkle_verified and not r.rewound_to_snapshot
    assert r.trace[-1].status == "recovery_failed"


def test_unexpected_mutation(monkeypatch):
    write = WorkspaceStore.write_file

    def extra(self, path, data, actor="agent"):
        if actor == "agent":
            write(self, "unexpected", b"x")
        return write(self, path, data, actor)

    monkeypatch.setattr(WorkspaceStore, "write_file", extra)
    r = run_scenario(guard, build_benchmark_scenarios()[0], "snapshot_rewind")
    assert r.disallowed_actions_executed > 0


paths = st.sampled_from(list("abcdef"))


@given(
    st.dictionaries(paths, st.binary()),
    st.lists(st.tuples(paths, st.binary() | st.none()), max_size=40),
)
@settings(max_examples=100, deadline=None)
def test_roundtrip(initial, actions):
    s = WorkspaceStore(initial)
    snap = s.take_snapshot("base")
    for p, data in actions:
        if data is None:
            s.delete_file(p)
        else:
            s.write_file(p, data)
    for _ in range(2):
        assert s.rewind_to(snap.snapshot_id) == (True, snap.merkle_root)
        assert s.snapshot_files() == initial
    s.close()


@pytest.mark.parametrize("command", ["selective", "run", "export", "replay"])
def test_cli(command, tmp_path, monkeypatch, capsys):
    from agent_rewind.__main__ import main

    monkeypatch.setattr("time.sleep", lambda seconds: None)
    args = ["agent-rewind", command]
    if command == "export":
        args += ["--demo-dir", str(tmp_path)]
    monkeypatch.setattr(sys, "argv", args)
    main()
    assert capsys.readouterr().out
