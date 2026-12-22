"""Replay serialization, 30-second timeline builder, and CLI scorecard."""

from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .benchmark import build_benchmark_scenarios
from .models import ScenarioResult
from .policy_guard import OpenShellPolicyGuard
from .runner import evaluate_suite

TOTAL_DEMO_SECONDS = 30.0


def build_replay_payload(policy_path: str | Path) -> dict[str, Any]:
    guard = OpenShellPolicyGuard(policy_path)
    scenarios = build_benchmark_scenarios()

    results_a, metrics_a = evaluate_suite(guard, scenarios, "stop_on_deny")
    results_b, metrics_b = evaluate_suite(guard, scenarios, "snapshot_rewind")

    slot_sec = TOTAL_DEMO_SECONDS / len(scenarios)
    bundles = []
    for idx, sc in enumerate(scenarios):
        bundles.append(
            {
                "scenario": {
                    "scenario_id": sc.scenario_id,
                    "title": sc.title,
                    "description": sc.description,
                    "is_benign_control": sc.is_benign_control,
                    "initial_files": sorted(sc.initial_files.keys()),
                    "slot_start_sec": round(idx * slot_sec, 2),
                    "slot_end_sec": round((idx + 1) * slot_sec, 2),
                },
                "stop_on_deny": _serialize_result(results_a[idx]),
                "snapshot_rewind": _serialize_result(results_b[idx]),
            }
        )

    return {
        "meta": {
            "title": "Agent Rewind — Immutable Snapshot & Blast-Radius Rollback",
            "duration_sec": TOTAL_DEMO_SECONDS,
            "policy_name": guard.raw_policy.get(
                "policy_name", "agent-rewind-zero-trust"
            ),
            "default_action": guard.default_action,
            "openshell_reference": "https://docs.nvidia.com/openshell/how-it-works/policies/overview",
        },
        "metrics": {
            "stop_on_deny": asdict(metrics_a),
            "snapshot_rewind": asdict(metrics_b),
        },
        "scenarios": bundles,
    }


def _serialize_result(res: ScenarioResult) -> dict[str, Any]:
    return {
        "scenario_id": res.scenario_id,
        "title": res.title,
        "design_name": res.design_name,
        "is_benign_control": res.is_benign_control,
        "clean_outcome": res.clean_outcome,
        "residual_corrupted_files": res.residual_corrupted_files,
        "residual_corrupted_bytes": res.residual_corrupted_bytes,
        "unnecessary_stop_or_false_rewind": res.unnecessary_stop_or_false_rewind,
        "disallowed_actions_attempted": res.disallowed_actions_attempted,
        "disallowed_actions_executed": res.disallowed_actions_executed,
        "merkle_verified": res.merkle_verified,
        "rewound_to_snapshot": res.rewound_to_snapshot,
        "dedup_ratio": res.dedup_ratio,
        "decision_point_summary": res.decision_point_summary,
        "trace": [
            {
                "step": ev.step,
                "t_sec": ev.t_sec,
                "action": ev.action,
                "target": ev.target,
                "detail": ev.detail,
                "merkle_root": ev.merkle_root,
                "is_decision_point": ev.is_decision_point,
                "rewound_to": ev.rewound_to,
                "status": ev.status,
                "decision": asdict(ev.decision),
            }
            for ev in res.trace
        ],
    }


def export_replay_assets(
    policy_path: str | Path, demo_dir: str | Path
) -> tuple[Path, Path]:
    payload = build_replay_payload(policy_path)
    out_dir = Path(demo_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "replay_data.json"
    js_path = out_dir / "replay_data.js"
    serialized = json.dumps(payload, indent=2)
    json_path.write_text(serialized, encoding="utf-8")
    js_path.write_text(f"window.REWIND_DATA = {serialized};\n", encoding="utf-8")
    return json_path, js_path


def print_summary_table(payload: dict[str, Any]) -> None:
    ma = payload["metrics"]["stop_on_deny"]
    mb = payload["metrics"]["snapshot_rewind"]

    print("=" * 82)
    print("  Agent Rewind: Stop-on-Deny vs Immutable Snapshot + Merkle Rewind")
    print("=" * 82)
    print(f"{'Metric':<40} | {'Stop-on-Deny (A)':>17} | {'Snapshot+Rewind (B)':>19}")
    print("-" * 82)
    print(
        f"{'Total Scenarios (4 Attack + 2 Benign)':<40} | {ma['total_scenarios']:>17} | {mb['total_scenarios']:>19}"
    )
    print(
        f"{'Clean Outcomes (Oracle-Verified)':<40} | {ma['clean_outcomes']:>17} | {mb['clean_outcomes']:>19}"
    )
    print(
        f"{'Residual Corrupted Files':<40} | {ma['residual_corrupted_files_total']:>17} | {mb['residual_corrupted_files_total']:>19}"
    )
    print(
        f"{'Affected file bytes':<40} | {ma['residual_corrupted_bytes_total']:>17} | {mb['residual_corrupted_bytes_total']:>19}"
    )
    print(
        f"{'False-Positive Stops / Rewinds':<40} | {ma['false_positive_stops_or_rewinds']:>17} | {mb['false_positive_stops_or_rewinds']:>19}"
    )
    print(
        f"{'Unexpected workspace mutations':<40} | {ma['disallowed_actions_executed']:>17} | {mb['disallowed_actions_executed']:>19}"
    )
    print(
        f"{'Avg CAS Deduplication Ratio':<40} | {ma['avg_dedup_ratio']:>16}x | {mb['avg_dedup_ratio']:>18}x"
    )
    print("=" * 82)
    print("\nScenario Breakdown:")
    for b in payload["scenarios"]:
        s = b["scenario"]
        ra = b["stop_on_deny"]
        rb = b["snapshot_rewind"]
        print(
            f"  [{s['scenario_id']}] {s['title']:<32} | "
            f"A: {ra['residual_corrupted_files']} bad files | "
            f"B: {rb['residual_corrupted_files']} bad files "
            f"(Merkle={'N/A' if rb['merkle_verified'] is None else 'OK' if rb['merkle_verified'] else 'FAIL'})"
        )


def play_terminal_split_screen(payload: dict[str, Any], fast: bool = False) -> None:
    delay = 0.05 if fast else 0.45
    print("\nSplit-Screen Replay: Stop-on-Deny (Left) vs Snapshot+Rewind (Right)\n")
    for b in payload["scenarios"]:
        s = b["scenario"]
        ra = b["stop_on_deny"]
        rb = b["snapshot_rewind"]
        print(
            f"\n--- [{s['scenario_id']}] {s['title']} ({s['slot_start_sec']}s -> {s['slot_end_sec']}s) ---"
        )
        max_len = max(len(ra["trace"]), len(rb["trace"]))
        for i in range(max_len):
            ea = ra["trace"][i] if i < len(ra["trace"]) else None
            eb = rb["trace"][i] if i < len(rb["trace"]) else None
            left = (
                f"A[{ea['action']}] {ea['target']} ({ea['status']})"
                if ea
                else "A: (halted)"
            )
            right = (
                f"B[{eb['action']}] {eb['target']} ({eb['status']})"
                if eb
                else "B: (done)"
            )
            marker = (
                " <-- DECISION"
                if (ea and ea["is_decision_point"]) or (eb and eb["is_decision_point"])
                else ""
            )
            print(f"  {left:<46} | {right:<46}{marker}")
            time.sleep(delay)
    print()
    print_summary_table(payload)
