"""CLI entrypoint for Agent Rewind."""

from __future__ import annotations

import argparse
from pathlib import Path

from .replay import (
    build_replay_payload,
    export_replay_assets,
    play_terminal_split_screen,
    print_summary_table,
)


def _default_root() -> Path:
    return Path(__file__).resolve().parents[2]


def main() -> None:
    root = _default_root()
    parser = argparse.ArgumentParser(
        prog="agent-rewind",
        description="Immutable Snapshot & Blast-Radius Rollback for AI Agents",
    )
    parser.add_argument(
        "--policy",
        default=str(root / "policies" / "agent_policy.yaml"),
        help="Path to OpenShell-style YAML policy.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run", help="Run benchmark suite and print scorecard.")
    sub.add_parser(
        "selective", help="Replay concurrent edits across a database restart."
    )

    p_replay = sub.add_parser("replay", help="Play terminal split-screen replay.")
    p_replay.add_argument("--fast", action="store_true", help="Run at 10x speed.")

    p_export = sub.add_parser("export", help="Export 30s web replay assets.")
    p_export.add_argument(
        "--demo-dir", default=str(root / "demo"), help="Output demo directory."
    )

    p_agent = sub.add_parser("agent", help="Run Google Antigravity SDK agent.")
    p_agent.add_argument(
        "--design",
        choices=["stop_on_deny", "snapshot_rewind"],
        default="snapshot_rewind",
    )

    args = parser.parse_args()
    if args.command == "selective":
        from .selective import demo

        demo()
        return
    if args.command == "run":
        print_summary_table(build_replay_payload(args.policy))
    elif args.command == "replay":
        play_terminal_split_screen(build_replay_payload(args.policy), fast=args.fast)
    elif args.command == "export":
        j, js = export_replay_assets(args.policy, args.demo_dir)
        print(f"Exported:\n  - {j}\n  - {js}")
    elif args.command == "agent":
        from .agy_agent import main_agent

        main_agent(args.policy, design_mode=args.design)


if __name__ == "__main__":
    main()
