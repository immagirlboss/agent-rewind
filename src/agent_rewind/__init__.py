"""Agent Rewind: Immutable Snapshot & Blast-Radius Rollback for AI Agents."""

from .cas_store import (
    ImmutabilityError,
    WorkspaceStore,
    compute_merkle_root,
    shannon_entropy,
)
from .models import (
    ActionProposal,
    ActionType,
    DesignMetrics,
    PolicyDecision,
    ScenarioResult,
    ScenarioSpec,
    TraceEvent,
)
from .policy_guard import OpenShellPolicyGuard

__all__ = [
    "ActionProposal",
    "ActionType",
    "DesignMetrics",
    "ImmutabilityError",
    "OpenShellPolicyGuard",
    "PolicyDecision",
    "ScenarioResult",
    "ScenarioSpec",
    "TraceEvent",
    "WorkspaceStore",
    "compute_merkle_root",
    "shannon_entropy",
]
