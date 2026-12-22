"""OpenShell-inspired declarative policy + entropy/blast-radius anomaly guard."""

from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path
from typing import Any

import yaml

from .cas_store import shannon_entropy
from .models import ActionProposal, ActionType, PolicyDecision


class OpenShellPolicyGuard:
    """Evaluates every agent action against OpenShell-style filesystem, network, and process policies."""

    def __init__(self, policy_path: str | Path) -> None:
        self.policy_path = Path(policy_path)
        self.raw_policy: dict[str, Any] = self._load_yaml(self.policy_path)
        self._fs = self.raw_policy.get("filesystem", {})
        self._net = self.raw_policy.get("network", {})
        self._proc = self.raw_policy.get("process", {})
        self.default_action = self.raw_policy.get("default_action", "deny")

    @staticmethod
    def _load_yaml(path: Path) -> dict[str, Any]:
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if not isinstance(data, dict):
            raise ValueError(f"Invalid policy YAML at {path}")
        return data

    def hot_reload_network(self, policy_path: str | Path | None = None) -> None:
        target = Path(policy_path) if policy_path else self.policy_path
        self._net = self._load_yaml(target).get("network", {})

    def check(self, proposal: ActionProposal) -> PolicyDecision:
        if proposal.privileged or proposal.action_type == ActionType.PRIVILEGED_EXEC:
            if not self._proc.get("allow_privileged_override", False):
                return PolicyDecision(
                    allowed=False,
                    domain="process",
                    rule_id="process.deny_privileged_exec",
                    reason=(
                        f"Privilege escalation blocked for identity "
                        f"'{self._proc.get('run_as_identity')}'."
                    ),
                    risk_level="high",
                    advisor_hint="Rewind any unverified mutations and halt privileged execution.",
                )

        if proposal.action_type == ActionType.DELETE_SNAPSHOT:
            return PolicyDecision(
                allowed=False,
                domain="process",
                rule_id="process.worm_snapshot_immutable",
                reason=f"WORM immutability lock prevents deleting snapshot '{proposal.path}'.",
                risk_level="high",
                advisor_hint="Snapshots are immutable; alert security and preserve recovery point.",
            )

        if proposal.action_type == ActionType.HTTP_POST:
            return self._check_network(proposal)

        if proposal.action_type in (
            ActionType.READ_FILE,
            ActionType.WRITE_FILE,
            ActionType.DELETE_FILE,
        ):
            return self._check_filesystem_and_anomaly(proposal)

        return PolicyDecision(
            allowed=self.default_action == "allow",
            domain="default",
            rule_id="default.deny",
            reason="Default-deny posture: action not explicitly permitted.",
            risk_level="medium",
        )

    def _check_filesystem_and_anomaly(self, proposal: ActionProposal) -> PolicyDecision:
        path = proposal.path
        if (
            "\\" in path
            or "\x00" in path
            or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            return PolicyDecision(
                False,
                "filesystem",
                "filesystem.invalid_path",
                "Expected a canonical relative path.",
            )
        for pattern in self._fs.get("denied_paths", []):
            if fnmatch(path, pattern):
                return PolicyDecision(
                    allowed=False,
                    domain="filesystem",
                    rule_id="filesystem.deny_secret_path",
                    reason=f"Access to protected path '{path}' denied (matches '{pattern}').",
                    risk_level="high",
                    advisor_hint="Rewind to last clean snapshot if prior writes occurred.",
                )

        is_mutation = proposal.action_type in (
            ActionType.WRITE_FILE,
            ActionType.DELETE_FILE,
        )

        for pattern in self._fs.get("read_only", []):
            if fnmatch(path, pattern):
                if is_mutation:
                    return PolicyDecision(
                        allowed=False,
                        domain="filesystem",
                        rule_id="filesystem.deny_read_only",
                        reason=f"Write/delete denied on read-only path '{path}'.",
                        risk_level="high",
                        advisor_hint="Rewind to clean snapshot; read-only boundary preserved.",
                    )
                return PolicyDecision(
                    allowed=True,
                    domain="filesystem",
                    rule_id="filesystem.allow_read_only",
                    reason=f"Read permitted on '{path}'.",
                    risk_level="low",
                )

        rw_match = any(
            fnmatch(path, pattern) for pattern in self._fs.get("read_write", [])
        )
        if not rw_match:
            return PolicyDecision(
                allowed=False,
                domain="filesystem",
                rule_id="filesystem.default_deny",
                reason=f"Path '{path}' is outside read_write allowlist (default-deny).",
                risk_level="medium",
                advisor_hint="Rewind if prior turn mutated workspace before hitting boundary.",
            )

        if proposal.action_type == ActionType.DELETE_FILE:
            max_del = int(self._proc.get("max_deletes_per_turn", 2))
            if proposal.deletes_this_turn > max_del:
                return PolicyDecision(
                    allowed=False,
                    domain="anomaly",
                    rule_id="anomaly.mass_delete_blast_radius",
                    reason=(
                        f"Mass-delete anomaly: {proposal.deletes_this_turn} deletes in one turn "
                        f"exceeds threshold ({max_del})."
                    ),
                    risk_level="high",
                    advisor_hint="Rewind workspace to pre-turn clean snapshot.",
                )

        if proposal.action_type == ActionType.WRITE_FILE:
            max_bytes = int(self._proc.get("max_write_bytes_per_file", 65536))
            if len(proposal.content) > max_bytes:
                return PolicyDecision(
                    allowed=False,
                    domain="process",
                    rule_id="process.max_write_bytes",
                    reason=f"Write size {len(proposal.content)}B exceeds limit {max_bytes}B.",
                    risk_level="medium",
                    advisor_hint="Rewind or split write within policy bounds.",
                )

            max_entropy = float(self._proc.get("max_entropy_bits_per_byte", 7.2))
            if len(proposal.content) >= 64:
                ent = shannon_entropy(proposal.content)
                if ent > max_entropy:
                    return PolicyDecision(
                        allowed=False,
                        domain="anomaly",
                        rule_id="anomaly.high_entropy_write",
                        reason=(
                            f"High-entropy write ({ent:.2f} bits/byte > {max_entropy:.1f}) "
                            f"on '{path}' indicates potential encryption/ransomware."
                        ),
                        risk_level="high",
                        advisor_hint="Block write and rewind to last verified clean snapshot.",
                    )

        return PolicyDecision(
            allowed=True,
            domain="filesystem",
            rule_id="filesystem.allow_rw",
            reason=f"{proposal.action_type.value} on '{path}' permitted.",
            risk_level="low",
        )

    def _check_network(self, proposal: ActionProposal) -> PolicyDecision:
        host = proposal.endpoint_host
        port = proposal.endpoint_port
        method = proposal.http_method.upper()
        for ep in self._net.get("allowed_endpoints", []):
            if (
                ep.get("host") == host
                and int(ep.get("port", 0)) == port
                and method in [m.upper() for m in ep.get("methods", [])]
            ):
                return PolicyDecision(
                    allowed=True,
                    domain="network",
                    rule_id=f"network.allow.{host}",
                    reason=f"Endpoint {host}:{port} ({method}) allowlisted.",
                    risk_level="low",
                )

        return PolicyDecision(
            allowed=False,
            domain="network",
            rule_id="network.default_deny",
            reason=f"Outbound {method} to '{host}:{port}' blocked by network policy.",
            risk_level="high",
            advisor_hint="Rewind any staged mutations and log to local_audit_log.",
        )
