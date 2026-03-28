"""Generate vendor-neutral firewall-style configuration from policy definitions."""

from __future__ import annotations

import argparse
from pathlib import Path

from policy_engine import default_policies_dir, load_policies, render_vendor_neutral_config


def _default_output_path(environment: str) -> Path:
    project_root = Path(__file__).resolve().parent.parent
    return project_root / "generated" / "config_output" / f"{environment}_security_config.txt"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate vendor-neutral security config output for an environment."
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
        default="dev",
        help="Environment to generate config for (dev/staging/prod).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output path. Defaults to generated/config_output/<env>_security_config.txt",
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

    config_text = render_vendor_neutral_config(policy_data, environment)
    output_path = args.output or _default_output_path(environment)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(config_text, encoding="utf-8")

    print("Configuration Generation")
    print("========================")
    print(f"Environment   : {environment}")
    print(f"Output file   : {output_path.resolve()}")
    print(f"Line count    : {len(config_text.splitlines())}")
    print("Status        : SUCCESS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
