"""Export an environment-specific markdown security policy report."""

from __future__ import annotations

import argparse
import datetime as dt
from pathlib import Path

from policy_engine import (
    audit_policies,
    default_policies_dir,
    load_policies,
    rules_for_environment,
    summarize_policies,
    validate_policies,
)


def _default_report_path(environment: str) -> Path:
    project_root = Path(__file__).resolve().parent.parent
    return project_root / "generated" / "reports" / f"{environment}_security_report.md"


def _render_findings_table(findings: list[dict[str, str]]) -> str:
    if not findings:
        return "No audit findings for this environment."

    lines = ["| Severity | Category | Rule | Rule Set | Detail |", "|---|---|---|---|---|"]
    for finding in findings:
        detail = finding["detail"].replace("|", "/")
        lines.append(
            f"| {finding['severity']} | {finding['category']} | {finding['rule_name']} | "
            f"{finding['rule_set']} | {detail} |"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Export a markdown report with validation and audit results."
    )
    parser.add_argument(
        "--policies-dir",
        type=Path,
        default=default_policies_dir(),
        help="Path to policy definitions (default: ./policies).",
    )
    parser.add_argument(
        "--environment",
        type=str,
        default="prod",
        help="Environment to analyze (dev/staging/prod).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional markdown output path.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    environment = args.environment.strip()

    try:
        policy_data = load_policies(args.policies_dir)
    except Exception as exc:  # pylint: disable=broad-except
        print(f"[ERROR] Failed to load policy files: {exc}")
        return 2

    if environment not in policy_data.get("environments", {}):
        known = ", ".join(sorted(policy_data.get("environments", {}).keys())) or "none"
        print(f"[ERROR] Unknown environment '{environment}'. Known values: {known}")
        return 2

    validation_result = validate_policies(policy_data)
    audit_result = audit_policies(policy_data)
    summary = summarize_policies(policy_data, audit_result)

    env_rule_names = {rule.get("name", "") for rule in rules_for_environment(policy_data, environment)}
    env_findings = [
        finding for finding in audit_result["findings"] if finding["rule_name"] in env_rule_names
    ]

    risky_categories = sorted({finding["category"] for finding in env_findings})
    generated_at = dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
    env_doc = policy_data["environments"][environment]

    report_lines = [
        f"# Security Policy Automation Report ({environment})",
        "",
        f"- Generated at (UTC): {generated_at}",
        f"- Environment analyzed: `{environment}`",
        f"- Policy owner: `{env_doc.get('policy_owner', 'unassigned')}`",
        f"- Default action: `{env_doc.get('default_action', 'unknown')}`",
        "",
        "## Validation Status",
        "",
        f"- Validation passed: **{validation_result['summary']['validation_passed']}**",
        f"- Errors: **{validation_result['summary']['total_errors']}**",
        f"- Warnings: **{validation_result['summary']['total_warnings']}**",
        "",
        "## Environment Rule Coverage",
        "",
        f"- Active rules in environment: **{len(env_rule_names)}**",
        f"- Total rule catalog size: **{summary['total_rules']}**",
        f"- Risky rules (global): **{summary['risky_rules_count']}**",
        f"- Management exposures (global): **{summary['management_exposure_count']}**",
        "",
        "## Audit Findings",
        "",
        f"- Findings for `{environment}`: **{len(env_findings)}**",
        f"- High severity: **{sum(1 for finding in env_findings if finding['severity'] == 'HIGH')}**",
        f"- Medium severity: **{sum(1 for finding in env_findings if finding['severity'] == 'MEDIUM')}**",
        f"- Low severity: **{sum(1 for finding in env_findings if finding['severity'] == 'LOW')}**",
        "",
        _render_findings_table(env_findings),
        "",
        "## Risky Patterns",
        "",
        (
            "- No risky patterns detected for this environment."
            if not risky_categories
            else "\n".join(f"- `{category}`" for category in risky_categories)
        ),
        "",
        "## Recommendations",
        "",
        *[f"- {recommendation}" for recommendation in audit_result["recommendations"]],
        "",
        "## Notes",
        "",
        "- This report is generated from structured policy definitions.",
        "- Findings support pre-deployment review and policy hygiene workflows.",
    ]

    output_path = args.output or _default_report_path(environment)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    report_content = "\n".join(report_lines).rstrip() + "\n"
    output_path.write_text(report_content, encoding="utf-8")

    print("Report Export")
    print("=============")
    print(f"Environment : {environment}")
    print(f"Output file : {output_path.resolve()}")
    print(f"Findings    : {len(env_findings)}")
    print("Status      : SUCCESS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
