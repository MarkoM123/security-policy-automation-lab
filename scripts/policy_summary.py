"""Produce concise metrics for policy size, scope, and risk posture."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from policy_engine import audit_policies, default_policies_dir, load_policies, summarize_policies


def _default_output_path() -> Path:
    project_root = Path(__file__).resolve().parent.parent
    return project_root / "generated" / "summaries" / "policy_summary.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate a policy summary with rule volume and risk metrics."
    )
    parser.add_argument(
        "--policies-dir",
        type=Path,
        default=default_policies_dir(),
        help="Path to policy definitions (default: ./policies).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write summary JSON.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        policy_data = load_policies(args.policies_dir)
    except Exception as exc:  # pylint: disable=broad-except
        print(f"[ERROR] Failed to load policy files: {exc}")
        return 2

    audit_result = audit_policies(policy_data)
    summary = summarize_policies(policy_data, audit_result)

    print("Policy Summary")
    print("==============")
    print(f"Total rules                  : {summary['total_rules']}")
    print(f"Risky rules                  : {summary['risky_rules_count']}")
    print(f"Management exposure count    : {summary['management_exposure_count']}")
    print(f"External-facing service count: {summary['external_facing_services_count']}")
    print("")
    print("Rules per environment")
    print("---------------------")
    for env_name, count in summary["rules_per_environment"].items():
        print(f"- {env_name}: {count}")
    print("")
    print("Rules per source zone")
    print("---------------------")
    for zone, count in summary["rules_per_zone"]["source"].items():
        print(f"- {zone}: {count}")

    output_path = args.output or _default_output_path()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("")
    print(f"JSON summary written to: {output_path.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
