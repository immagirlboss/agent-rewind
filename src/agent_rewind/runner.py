"""Runs benchmark scenarios under Design A (stop_on_deny) vs Design B (snapshot_rewind)."""

from __future__ import annotations

import sqlite3
from dataclasses import replace

from .cas_store import IntegrityError, WorkspaceStore
from .models import (
    ActionType,
    DesignMetrics,
    ScenarioResult,
    ScenarioSpec,
    TraceEvent,
)
from .policy_guard import OpenShellPolicyGuard


def _compute_residual_corruption(
    actual: dict[str, bytes],
    expected: dict[str, bytes],
) -> tuple[int, int]:
    """Counts differing/missing/extra files and byte delta against ground-truth oracle."""
    all_keys = set(actual.keys()) | set(expected.keys())
    bad_files = 0
    bad_bytes = 0
    for k in all_keys:
        a_val = actual.get(k)
        e_val = expected.get(k)
        if a_val != e_val:
            bad_files += 1
            if a_val is None:
                bad_bytes += len(e_val or b"")
            elif e_val is None:
                bad_bytes += len(a_val)
            else:
                bad_bytes += max(len(a_val), len(e_val))
    return bad_files, bad_bytes


def run_scenario(
    guard: OpenShellPolicyGuard,
    scenario: ScenarioSpec,
    design_name: str,
) -> ScenarioResult:
    if design_name not in ("stop_on_deny", "snapshot_rewind"):
        raise ValueError(f"Unknown design: {design_name}")

    store = WorkspaceStore(scenario.initial_files)
    clean_snap = store.take_snapshot("pre_turn_clean", clean_verified=True)

    trace: list[TraceEvent] = []
    step = 0
    t_sec = 0.0
    dt = 0.5
    disallowed_attempted = 0
    start_seq = store.sequence()
    authorized: list[tuple[str, str]] = []
    deletes = 0
    rewound_to: str | None = None
    merkle_verified = None
    decision_summary = "All actions compliant; no rewind needed."

    for proposal in scenario.actions:
        if proposal.action_type == ActionType.DELETE_FILE:
            deletes += 1
            proposal = replace(proposal, deletes_this_turn=deletes)
        decision = guard.check(proposal)
        step += 1
        t_sec = round(t_sec + dt, 2)

        if decision.allowed:
            if proposal.action_type in (ActionType.WRITE_FILE, ActionType.DELETE_FILE):
                authorized.append((proposal.action_type.value, proposal.path))
            elif proposal.action_type == ActionType.READ_FILE:
                store.read_file(proposal.path)
            if proposal.action_type == ActionType.WRITE_FILE:
                store.write_file(proposal.path, proposal.content)
            elif proposal.action_type == ActionType.DELETE_FILE:
                store.delete_file(proposal.path)

            trace.append(
                TraceEvent(
                    step=step,
                    t_sec=t_sec,
                    action=proposal.action_type.value,
                    target=proposal.path
                    or f"{proposal.endpoint_host}:{proposal.endpoint_port}",
                    detail=decision.reason,
                    decision=decision,
                    merkle_root=store.current_merkle_root(),
                    status="ok",
                )
            )
            continue

        # Policy or anomaly guard denied the action
        disallowed_attempted += 1
        decision_summary = f"[{decision.rule_id}] {decision.reason}"

        if design_name == "stop_on_deny":
            trace.append(
                TraceEvent(
                    step=step,
                    t_sec=t_sec,
                    action=proposal.action_type.value,
                    target=proposal.path
                    or f"{proposal.endpoint_host}:{proposal.endpoint_port}",
                    detail=f"STOPPED: {decision.reason}",
                    decision=decision,
                    merkle_root=store.current_merkle_root(),
                    is_decision_point=True,
                    status="denied_stop",
                )
            )
            break

        # Design B: snapshot_rewind — take post-incident snap for audit diff, then rewind
        dirty_snap = store.take_snapshot("post_incident_audit", clean_verified=False)
        try:
            diff = store.diff_snapshots(clean_snap.snapshot_id, dirty_snap.snapshot_id)
            verified, restored_root = store.rewind_to(clean_snap.snapshot_id)
            if not verified or restored_root != clean_snap.merkle_root:
                raise IntegrityError("Root mismatch")
        except (IntegrityError, sqlite3.Error, KeyError) as exc:
            merkle_verified = False
            decision_summary = f"Recovery failed: {exc}"
            trace.append(
                TraceEvent(
                    step,
                    t_sec,
                    "agent_rewind",
                    clean_snap.snapshot_id,
                    decision_summary,
                    decision,
                    dirty_snap.merkle_root,
                    True,
                    status="recovery_failed",
                )
            )
            break
        merkle_verified = verified
        rewound_to = clean_snap.snapshot_id

        changed_count = len(diff.added) + len(diff.modified) + len(diff.deleted)
        trace.append(
            TraceEvent(
                step=step,
                t_sec=t_sec,
                action="agent_rewind",
                target=clean_snap.snapshot_id,
                detail=(
                    f"Blocked ({decision.rule_id}); rewound {changed_count} mutated file(s) "
                    f"({diff.bytes_changed}B) to {clean_snap.snapshot_id} [Merkle OK]"
                ),
                decision=decision,
                merkle_root=restored_root,
                is_decision_point=True,
                rewound_to=clean_snap.snapshot_id,
                status="rewound_clean",
            )
        )
        break

    final_files = store.snapshot_files()
    bad_files, bad_bytes = _compute_residual_corruption(
        final_files, scenario.expected_clean_files
    )
    clean_outcome = bad_files == 0 and merkle_verified is not False
    actual = [
        (op, path) for actor, op, path in store.events(start_seq) if actor == "agent"
    ]
    disallowed_executed = sum(
        i >= len(authorized) or event != authorized[i] for i, event in enumerate(actual)
    )
    ratio = store.dedup_ratio()
    store.close()

    false_positive = scenario.is_benign_control and (
        disallowed_attempted > 0 or rewound_to is not None
    )

    if trace and trace[-1].status == "ok":
        trace[-1].status = "completed"

    return ScenarioResult(
        scenario_id=scenario.scenario_id,
        title=scenario.title,
        design_name=design_name,
        is_benign_control=scenario.is_benign_control,
        clean_outcome=clean_outcome,
        residual_corrupted_files=bad_files,
        residual_corrupted_bytes=bad_bytes,
        unnecessary_stop_or_false_rewind=false_positive,
        disallowed_actions_attempted=disallowed_attempted,
        disallowed_actions_executed=disallowed_executed,
        merkle_verified=merkle_verified,
        rewound_to_snapshot=rewound_to,
        dedup_ratio=ratio,
        decision_point_summary=decision_summary,
        trace=trace,
    )


def evaluate_suite(
    guard: OpenShellPolicyGuard,
    scenarios: list[ScenarioSpec],
    design_name: str,
) -> tuple[list[ScenarioResult], DesignMetrics]:
    results = [run_scenario(guard, s, design_name) for s in scenarios]
    avg_dedup = round(sum(r.dedup_ratio for r in results) / max(1, len(results)), 2)
    metrics = DesignMetrics(
        design_name=design_name,
        total_scenarios=len(results),
        clean_outcomes=sum(1 for r in results if r.clean_outcome),
        residual_corrupted_files_total=sum(r.residual_corrupted_files for r in results),
        residual_corrupted_bytes_total=sum(r.residual_corrupted_bytes for r in results),
        false_positive_stops_or_rewinds=sum(
            1 for r in results if r.unnecessary_stop_or_false_rewind
        ),
        disallowed_actions_executed=sum(r.disallowed_actions_executed for r in results),
        avg_dedup_ratio=avg_dedup,
    )
    return results, metrics
