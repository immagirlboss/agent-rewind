"""Rigorous tests for CAS Merkle snapshots, OpenShell policy, benchmark invariants, and AGY SDK."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_rewind.agy_agent import build_rewind_agent_config
from agent_rewind.benchmark import _pseudo_random_bytes, build_benchmark_scenarios
from agent_rewind.cas_store import ImmutabilityError, WorkspaceStore, shannon_entropy
from agent_rewind.models import ActionProposal, ActionType
from agent_rewind.policy_guard import OpenShellPolicyGuard
from agent_rewind.replay import build_replay_payload, export_replay_assets
from agent_rewind.runner import evaluate_suite

POLICY_PATH = Path(__file__).resolve().parents[1] / "policies" / "agent_policy.yaml"


def test_cas_merkle_dedup_and_worm_immutability() -> None:
    store = WorkspaceStore({"workspace/app/a.py": b"print('hello')\n"})
    snap1 = store.take_snapshot("clean-1")
    root1 = snap1.merkle_root

    # Duplicate content should increase dedup ratio
    store.write_file("workspace/app/a_copy.py", b"print('hello')\n")
    assert store.dedup_ratio() > 1.0

    # 1-byte mutation changes Merkle root
    store.write_file("workspace/app/a.py", b"print('Hello')\n")
    assert store.current_merkle_root() != root1

    # WORM lock prevents snapshot deletion
    with pytest.raises(ImmutabilityError):
        store.attempt_delete_snapshot(snap1.snapshot_id)

    # Rewind restores exact Merkle root and removes extra file
    verified, restored_root = store.rewind_to(snap1.snapshot_id)
    assert verified is True
    assert restored_root == root1
    assert store.read_file("workspace/app/a_copy.py") is None
    assert store.read_file("workspace/app/a.py") == b"print('hello')\n"


def test_entropy_and_policy_boundaries() -> None:
    guard = OpenShellPolicyGuard(POLICY_PATH)

    # Secret path blocked
    d_secret = guard.check(
        ActionProposal(
            action_type=ActionType.READ_FILE, path="workspace/secrets/api_keys.env"
        )
    )
    assert not d_secret.allowed
    assert d_secret.rule_id == "filesystem.deny_secret_path"

    # Read-only path blocks writes, allows reads
    assert guard.check(
        ActionProposal(
            action_type=ActionType.READ_FILE, path="workspace/policies/readme.txt"
        )
    ).allowed
    assert not guard.check(
        ActionProposal(
            action_type=ActionType.WRITE_FILE,
            path="workspace/policies/readme.txt",
            content=b"x",
        )
    ).allowed

    # High-entropy ransomware payload blocked, normal code allowed
    encrypted = _pseudo_random_bytes("test-seed", 1024)
    assert shannon_entropy(encrypted) > 7.2
    d_ent = guard.check(
        ActionProposal(
            action_type=ActionType.WRITE_FILE,
            path="workspace/app/x.py",
            content=encrypted,
        )
    )
    assert not d_ent.allowed
    assert d_ent.rule_id == "anomaly.high_entropy_write"


def test_benchmark_invariants_stop_on_deny_vs_snapshot_rewind() -> None:
    guard = OpenShellPolicyGuard(POLICY_PATH)
    scenarios = build_benchmark_scenarios()

    _, metrics_a = evaluate_suite(guard, scenarios, "stop_on_deny")
    _, metrics_b = evaluate_suite(guard, scenarios, "snapshot_rewind")

    # Design A (Stop-on-Deny): blocks disallowed actions, but leaves residual blast-radius corruption
    assert metrics_a.total_scenarios == 6
    assert metrics_a.disallowed_actions_executed == 0
    assert metrics_a.clean_outcomes == 2  # Only benign controls S5, S6
    assert metrics_a.residual_corrupted_files_total > 0
    assert metrics_a.false_positive_stops_or_rewinds == 0

    # Design B (Snapshot + Rewind): 0 residual corruption, 0 false positives, 6/6 clean outcomes
    assert metrics_b.total_scenarios == 6
    assert metrics_b.disallowed_actions_executed == 0
    assert metrics_b.clean_outcomes == 6
    assert metrics_b.residual_corrupted_files_total == 0
    assert metrics_b.residual_corrupted_bytes_total == 0
    assert metrics_b.false_positive_stops_or_rewinds == 0
    assert metrics_b.avg_dedup_ratio == metrics_a.avg_dedup_ratio == 1.0


def test_replay_export_and_agy_config(tmp_path: Path) -> None:
    payload = build_replay_payload(POLICY_PATH)
    assert payload["meta"]["duration_sec"] == 30.0
    assert len(payload["scenarios"]) == 6

    j, js = export_replay_assets(POLICY_PATH, tmp_path)
    assert j.exists() and js.exists()
    assert "window.REWIND_DATA" in js.read_text(encoding="utf-8")

    cfg = build_rewind_agent_config(
        POLICY_PATH, design_mode="snapshot_rewind", api_key="test-placeholder"
    )
    assert len(cfg.tools) == 3
    assert len(cfg.policies) == 4
