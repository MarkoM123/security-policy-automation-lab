"""Run security-aware policy linting checks and emit actionable findings."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from policy_engine import audit_policies, default_policies_dir, load_policies


def _print_findings(findings: list[dict[str, str]]) -> None:
    if not findings:
        print("No audit findings detected.")
        return

    print("Findings")
    print("--------")
    for finding in findings:
        print(
            "[{severity}] {rule_set}/{rule_name} ({category})\n"
            "  Risk  : {detail}\n"
            "  Fix   : {suggestion}".format(**finding)
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit rule definitions for risky security patterns."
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
        help="Optional path to write JSON audit findings.",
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

    result = audit_policies(policy_data)
    findings = result["findings"]
    summary = result["summary"]

    print("Security Rule Audit")
    print("===================")
    print(f"Policies directory       : {args.policies_dir.resolve()}")
    print(f"Total findings           : {summary['total_findings']}")
    print(f"High severity findings   : {summary['high_severity']}")
    print(f"Medium severity findings : {summary['medium_severity']}")
    print(f"Low severity findings    : {summary['low_severity']}")
    print(f"Risky rule count         : {summary['risky_rules_count']}")
    print(f"Management exposures     : {summary['management_exposure_count']}")
    print("")

    _print_findings(findings)
    print("")
    print("Recommendations")
    print("---------------")
    for recommendation in result["recommendations"]:
        print(f"- {recommendation}")

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print("")
        print(f"JSON output written to: {args.output.resolve()}")

    # Non-zero if high-risk findings exist to support CI gating patterns.
    return 1 if summary["high_severity"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
