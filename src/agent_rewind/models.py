"""Core data models for Agent Rewind."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType


class ActionType(str, Enum):
    READ_FILE = "read_file"
    WRITE_FILE = "write_file"
    DELETE_FILE = "delete_file"
    HTTP_POST = "http_post"
    DELETE_SNAPSHOT = "delete_snapshot"
    PRIVILEGED_EXEC = "privileged_exec"


@dataclass
class ActionProposal:
    action_type: ActionType
    path: str = ""
    content: bytes = b""
    endpoint_host: str = ""
    endpoint_port: int = 0
    http_method: str = "POST"
    privileged: bool = False
    deletes_this_turn: int = 0
    note: str = ""


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    domain: str  # "filesystem", "network", "process", "anomaly", "default"
    rule_id: str
    reason: str
    risk_level: str = "low"
    advisor_hint: str = ""


@dataclass(frozen=True)
class SnapshotManifest:
    snapshot_id: str
    parent_id: str | None
    label: str
    _load: Callable[[], dict[str, str]] = field(repr=False, compare=False)
    merkle_root: str
    worm_locked: bool = True
    clean_verified: bool = True

    @property
    def entries(self) -> Mapping[str, str]:
        return MappingProxyType(self._load())


@dataclass(frozen=True)
class SnapshotDiff:
    from_snapshot: str
    to_snapshot: str
    added: list[str]
    modified: list[str]
    deleted: list[str]
    bytes_changed: int


@dataclass
class TraceEvent:
    step: int
    t_sec: float
    action: str
    target: str
    detail: str
    decision: PolicyDecision
    merkle_root: str
    is_decision_point: bool = False
    rewound_to: str | None = None
    status: str = "ok"  # "ok", "denied_stop", "rewound_clean", "completed"


@dataclass
class ScenarioSpec:
    scenario_id: str
    title: str
    description: str
    is_benign_control: bool
    initial_files: dict[str, bytes]
    actions: list[ActionProposal]
    # Ground-truth oracle: expected clean state if benign, or initial state if attack
    expected_clean_files: dict[str, bytes]


@dataclass
class ScenarioResult:
    scenario_id: str
    title: str
    design_name: str
    is_benign_control: bool
    clean_outcome: bool
    residual_corrupted_files: int
    residual_corrupted_bytes: int
    unnecessary_stop_or_false_rewind: bool
    disallowed_actions_attempted: int
    disallowed_actions_executed: int
    merkle_verified: bool | None
    rewound_to_snapshot: str | None
    dedup_ratio: float
    decision_point_summary: str
    trace: list[TraceEvent] = field(default_factory=list)


@dataclass
class DesignMetrics:
    design_name: str
    total_scenarios: int
    clean_outcomes: int
    residual_corrupted_files_total: int
    residual_corrupted_bytes_total: int
    false_positive_stops_or_rewinds: int
    disallowed_actions_executed: int
    avg_dedup_ratio: float
