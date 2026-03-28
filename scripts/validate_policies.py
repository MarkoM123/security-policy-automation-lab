"""Validate security policy definitions for structure and cross-references."""

from __future__ import annotations

import argparse
from pathlib import Path

from policy_engine import default_policies_dir, load_policies, validate_policies


def _print_issues(issues: list[dict[str, str]]) -> None:
    if not issues:
        print("No validation issues found.")
        return

    print("Validation Issues")
    print("-----------------")
    for issue in issues:
        print(f"[{issue['severity']}] {issue['location']} - {issue['message']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate structured security policy files in policies/."
    )
    parser.add_argument(
        "--policies-dir",
        type=Path,
        default=default_policies_dir(),
        help="Path to policy definitions (default: ./policies).",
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

    result = validate_policies(policy_data)
    summary = result["summary"]
    issues = result["issues"]

    print("Security Policy Validation")
    print("==========================")
    print(f"Policies directory : {args.policies_dir.resolve()}")
    print(f"Total rules        : {summary['total_rules']}")
    print(f"Environments       : {summary['total_environments']}")
    print(f"Errors             : {summary['total_errors']}")
    print(f"Warnings           : {summary['total_warnings']}")
    print("")

    _print_issues(issues)
    print("")
    print(
        "Validation status  : {status}".format(
            status="PASSED" if summary["validation_passed"] else "FAILED"
        )
    )

    return 0 if summary["validation_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
