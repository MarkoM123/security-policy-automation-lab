"""Shared policy loading, validation, audit, and rendering utilities."""

from __future__ import annotations

import datetime as dt
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover - environment dependent
    yaml = None

ALLOWED_ACTIONS = {"allow", "deny"}
ANY_GROUP_TOKENS = {"any", "any_ipv4", "any_ipv6", "*"}
MANAGEMENT_SERVICES = {"ssh", "ldap", "rdp", "winrm", "snmp", "telnet"}
EXTERNAL_SOURCE_GROUPS = {"any_ipv4", "external_partners"}


class PolicyLoadError(Exception):
    """Raised when policy files cannot be loaded safely."""


def default_project_root() -> Path:
    """Return the project root based on this file location."""
    return Path(__file__).resolve().parent.parent


def default_policies_dir() -> Path:
    """Return the default policies directory path."""
    return default_project_root() / "policies"


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def _contains_any_group(groups: Iterable[str]) -> bool:
    return any(group in ANY_GROUP_TOKENS for group in groups)


def _load_yaml_file(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise PolicyLoadError(f"Policy file does not exist: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyLoadError(f"Unable to read file {path}: {exc}") from exc

    data: Dict[str, Any] | None = None
    yaml_error: str | None = None

    if yaml is not None:
        try:
            data = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            yaml_error = str(exc)
    else:
        yaml_error = "PyYAML is not installed."

    # JSON is valid YAML 1.2; this fallback keeps the project runnable without external packages.
    if data is None:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            message = (
                f"Invalid policy file format in {path}. "
                "Install PyYAML for YAML parsing or use JSON-compatible policy syntax."
            )
            if yaml_error:
                message = f"{message} YAML parser note: {yaml_error}"
            raise PolicyLoadError(message) from exc

    if data is None:
        return {}
    if not isinstance(data, dict):
        raise PolicyLoadError(f"YAML document root must be a mapping in {path}")
    return data


def load_policies(policies_dir: Path) -> Dict[str, Any]:
    """Load all policy files and return a normalized structure."""
    policies_dir = policies_dir.resolve()
    objects_dir = policies_dir / "objects"
    environments_dir = policies_dir / "environments"
    rules_dir = policies_dir / "rules"

    for required_dir in (objects_dir, environments_dir, rules_dir):
        if not required_dir.exists():
            raise PolicyLoadError(f"Required directory missing: {required_dir}")

    object_files = {
        "zones": objects_dir / "zones.yaml",
        "services": objects_dir / "services.yaml",
        "address_groups": objects_dir / "address_groups.yaml",
        "applications": objects_dir / "applications.yaml",
    }

    policy_data: Dict[str, Any] = {
        "objects": {},
        "environments": {},
        "rules": {},
        "rule_metadata": {},
        "source_files": {"objects": {}, "environments": {}, "rules": {}},
    }

    for section, path in object_files.items():
        data = _load_yaml_file(path)
        policy_data["objects"][section] = data.get(section, [])
        policy_data["source_files"]["objects"][section] = str(path)

    for env_path in sorted(environments_dir.glob("*.yaml")):
        env_data = _load_yaml_file(env_path)
        env_name = str(env_data.get("environment") or env_path.stem).strip()
        policy_data["environments"][env_name] = env_data
        policy_data["source_files"]["environments"][env_name] = str(env_path)

    for rule_path in sorted(rules_dir.glob("*.yaml")):
        rule_doc = _load_yaml_file(rule_path)
        rule_set_name = str(rule_doc.get("rule_set") or rule_path.stem).strip()
        policy_data["rules"][rule_set_name] = rule_doc.get("rules", [])
        policy_data["rule_metadata"][rule_set_name] = {
            "description": str(rule_doc.get("description", "")).strip()
        }
        policy_data["source_files"]["rules"][rule_set_name] = str(rule_path)

    return policy_data


def catalog_indexes(policy_data: Dict[str, Any]) -> Dict[str, set]:
    """Build indexed sets of object names for reference validation."""
    objects = policy_data.get("objects", {})
    return {
        "zones": {obj.get("name", "").strip() for obj in objects.get("zones", []) if isinstance(obj, dict)},
        "services": {
            obj.get("name", "").strip() for obj in objects.get("services", []) if isinstance(obj, dict)
        },
        "address_groups": {
            obj.get("name", "").strip()
            for obj in objects.get("address_groups", [])
            if isinstance(obj, dict)
        },
        "applications": {
            obj.get("name", "").strip()
            for obj in objects.get("applications", [])
            if isinstance(obj, dict)
        },
        "environments": set(policy_data.get("environments", {}).keys()),
        "rule_sets": set(policy_data.get("rules", {}).keys()),
    }


def iter_rules(policy_data: Dict[str, Any]) -> Iterable[Tuple[str, int, Dict[str, Any]]]:
    """Yield each rule with its ruleset and 1-based index."""
    for rule_set_name, rules in policy_data.get("rules", {}).items():
        if not isinstance(rules, list):
            continue
        for idx, rule in enumerate(rules, start=1):
            yield rule_set_name, idx, rule


def validate_policies(policy_data: Dict[str, Any]) -> Dict[str, Any]:
    """Validate object integrity and cross-references across all policies."""
    issues: List[Dict[str, str]] = []
    indexes = catalog_indexes(policy_data)

    def add_issue(severity: str, location: str, message: str) -> None:
        issues.append({"severity": severity, "location": location, "message": message})

    object_specs = {
        "zones": {"required": ["name", "description", "trust_level"], "list_fields": []},
        "services": {"required": ["name", "protocol", "port", "description"], "list_fields": []},
        "address_groups": {"required": ["name", "description", "owner", "members"], "list_fields": ["members"]},
        "applications": {
            "required": ["name", "description", "owner", "zones", "required_services"],
            "list_fields": ["zones", "required_services"],
        },
    }

    for section, spec in object_specs.items():
        objects = policy_data["objects"].get(section)
        location_base = f"objects/{section}.yaml"
        if not isinstance(objects, list):
            add_issue("ERROR", location_base, f"Expected a list for '{section}', found {type(objects).__name__}.")
            continue

        seen_names = set()
        for idx, obj in enumerate(objects, start=1):
            location = f"{location_base}:{idx}"
            if not isinstance(obj, dict):
                add_issue("ERROR", location, "Malformed object. Each item must be a mapping.")
                continue

            for field in spec["required"]:
                if field not in obj:
                    add_issue("ERROR", location, f"Missing required field '{field}'.")

            name = str(obj.get("name", "")).strip()
            if not name:
                add_issue("ERROR", location, "Object 'name' must be a non-empty string.")
                continue
            if name in seen_names:
                add_issue("ERROR", location, f"Duplicate object name '{name}' in section '{section}'.")
            seen_names.add(name)

            for list_field in spec["list_fields"]:
                if list_field in obj and not isinstance(obj[list_field], list):
                    add_issue("ERROR", location, f"Field '{list_field}' must be a list.")

    for app_idx, app in enumerate(policy_data["objects"].get("applications", []), start=1):
        if not isinstance(app, dict):
            continue
        location = f"objects/applications.yaml:{app_idx}"
        for zone in _as_list(app.get("zones")):
            if zone not in indexes["zones"]:
                add_issue("ERROR", location, f"Application references unknown zone '{zone}'.")
        for service in _as_list(app.get("required_services")):
            if service not in indexes["services"]:
                add_issue("ERROR", location, f"Application references unknown service '{service}'.")

    env_required_fields = ["environment", "description", "policy_owner", "default_action", "enabled_rule_sets"]
    if not policy_data["environments"]:
        add_issue("ERROR", "environments", "At least one environment file is required.")

    for env_name, env_data in policy_data["environments"].items():
        location = f"environments/{env_name}.yaml"
        if not isinstance(env_data, dict):
            add_issue("ERROR", location, "Environment document must be a mapping.")
            continue
        for field in env_required_fields:
            if field not in env_data:
                add_issue("ERROR", location, f"Missing required field '{field}'.")
        default_action = str(env_data.get("default_action", "")).lower()
        if default_action and default_action not in ALLOWED_ACTIONS:
            add_issue(
                "ERROR",
                location,
                f"Invalid default_action '{env_data.get('default_action')}'. Allowed values: {sorted(ALLOWED_ACTIONS)}.",
            )

        enabled_rule_sets = env_data.get("enabled_rule_sets", [])
        if not isinstance(enabled_rule_sets, list):
            add_issue("ERROR", location, "enabled_rule_sets must be a list.")
        else:
            for rule_set in enabled_rule_sets:
                if rule_set not in indexes["rule_sets"]:
                    add_issue("ERROR", location, f"Unknown rule set '{rule_set}' in enabled_rule_sets.")

        disabled_rules = env_data.get("disabled_rules", [])
        if disabled_rules and not isinstance(disabled_rules, list):
            add_issue("ERROR", location, "disabled_rules must be a list when present.")

    required_rule_fields = [
        "name",
        "description",
        "owner",
        "source_zones",
        "destination_zones",
        "source_groups",
        "destination_groups",
        "services",
        "applications",
        "action",
    ]
    list_rule_fields = [
        "source_zones",
        "destination_zones",
        "source_groups",
        "destination_groups",
        "services",
        "applications",
        "environments",
        "tags",
    ]

    seen_rule_names: Dict[str, str] = {}

    for rule_set, index, rule in iter_rules(policy_data):
        location = f"rules/{rule_set}.yaml:{index}"
        if not isinstance(rule, dict):
            add_issue("ERROR", location, "Malformed rule. Each rule must be a mapping.")
            continue

        for field in required_rule_fields:
            if field not in rule:
                add_issue("ERROR", location, f"Missing required field '{field}'.")

        rule_name = str(rule.get("name", "")).strip()
        if not rule_name:
            add_issue("ERROR", location, "Rule 'name' must be a non-empty string.")
            continue
        if rule_name in seen_rule_names:
            add_issue(
                "ERROR",
                location,
                f"Duplicate rule name '{rule_name}' detected (first seen at {seen_rule_names[rule_name]}).",
            )
        else:
            seen_rule_names[rule_name] = location

        for field in list_rule_fields:
            if field in rule and not isinstance(rule[field], list):
                add_issue("ERROR", location, f"Field '{field}' must be a list when present.")

        action = str(rule.get("action", "")).lower().strip()
        if action and action not in ALLOWED_ACTIONS:
            add_issue(
                "ERROR",
                location,
                f"Invalid action '{rule.get('action')}'. Allowed values: {sorted(ALLOWED_ACTIONS)}.",
            )

        if "priority" in rule and not isinstance(rule.get("priority"), int):
            add_issue("ERROR", location, "Field 'priority' must be an integer.")

        for source_zone in _as_list(rule.get("source_zones")):
            if source_zone not in indexes["zones"]:
                add_issue("ERROR", location, f"Unknown source zone '{source_zone}'.")
        for destination_zone in _as_list(rule.get("destination_zones")):
            if destination_zone not in indexes["zones"]:
                add_issue("ERROR", location, f"Unknown destination zone '{destination_zone}'.")
        for service in _as_list(rule.get("services")):
            if service not in indexes["services"]:
                add_issue("ERROR", location, f"Unknown service '{service}'.")
        for group in _as_list(rule.get("source_groups")):
            if group not in indexes["address_groups"]:
                add_issue("ERROR", location, f"Unknown source address group '{group}'.")
        for group in _as_list(rule.get("destination_groups")):
            if group not in indexes["address_groups"]:
                add_issue("ERROR", location, f"Unknown destination address group '{group}'.")
        for app in _as_list(rule.get("applications")):
            if app not in indexes["applications"]:
                add_issue("ERROR", location, f"Unknown application '{app}'.")
        for env_name in _as_list(rule.get("environments")):
            if env_name not in indexes["environments"]:
                add_issue("ERROR", location, f"Rule references unknown environment '{env_name}'.")

    error_count = sum(1 for issue in issues if issue["severity"] == "ERROR")
    warning_count = sum(1 for issue in issues if issue["severity"] == "WARNING")
    total_rules = sum(len(rules) for rules in policy_data["rules"].values() if isinstance(rules, list))

    return {
        "issues": issues,
        "summary": {
            "total_rules": total_rules,
            "total_environments": len(policy_data["environments"]),
            "total_errors": error_count,
            "total_warnings": warning_count,
            "validation_passed": error_count == 0,
        },
    }


def audit_policies(policy_data: Dict[str, Any]) -> Dict[str, Any]:
    """Run security-aware linting checks and return findings."""
    findings: List[Dict[str, str]] = []
    exact_signature_seen: Dict[Tuple[Any, ...], str] = {}
    deny_signatures_by_ruleset: Dict[str, Dict[Tuple[Any, ...], str]] = defaultdict(dict)

    def add_finding(
        severity: str,
        category: str,
        rule_set: str,
        rule_name: str,
        detail: str,
        suggestion: str,
    ) -> None:
        findings.append(
            {
                "severity": severity,
                "category": category,
                "rule_set": rule_set,
                "rule_name": rule_name,
                "detail": detail,
                "suggestion": suggestion,
            }
        )

    for rule_set, _, rule in iter_rules(policy_data):
        if not isinstance(rule, dict):
            continue

        rule_name = str(rule.get("name", "unnamed-rule")).strip() or "unnamed-rule"
        description = str(rule.get("description", "")).strip()
        owner = str(rule.get("owner", "")).strip()
        action = str(rule.get("action", "")).strip().lower()
        source_zones = _as_list(rule.get("source_zones"))
        destination_zones = _as_list(rule.get("destination_zones"))
        source_groups = _as_list(rule.get("source_groups"))
        destination_groups = _as_list(rule.get("destination_groups"))
        services = _as_list(rule.get("services"))

        if not description:
            add_finding(
                "MEDIUM",
                "missing-description",
                rule_set,
                rule_name,
                "Rule has no description, which reduces review context.",
                "Require concise business and security intent in descriptions.",
            )
        if not owner:
            add_finding(
                "MEDIUM",
                "missing-owner",
                rule_set,
                rule_name,
                "Rule has no explicit owner for accountability.",
                "Add an owner team or role for lifecycle management.",
            )

        any_source = _contains_any_group(source_groups)
        any_destination = _contains_any_group(destination_groups)
        management_services = sorted(set(services) & MANAGEMENT_SERVICES)
        allows_traffic = action == "allow"

        if allows_traffic and any_source and any_destination:
            add_finding(
                "HIGH",
                "overly-permissive",
                rule_set,
                rule_name,
                "Rule effectively allows traffic from any source to any destination.",
                "Constrain source and destination groups to least privilege.",
            )
        elif allows_traffic and (any_source or any_destination):
            add_finding(
                "MEDIUM",
                "broad-scope",
                rule_set,
                rule_name,
                "Rule uses broad source/destination coverage via any-style address groups.",
                "Replace broad groups with managed, narrower address objects.",
            )

        if allows_traffic and len(source_zones) > 1 and len(destination_zones) > 1:
            add_finding(
                "LOW",
                "broad-zone-matrix",
                rule_set,
                rule_name,
                "Rule spans multiple source and destination zones, increasing blast radius.",
                "Split into explicit zone-pair rules with separate review ownership.",
            )

        if allows_traffic and management_services:
            internet_or_external = "internet" in source_zones or any(
                group in EXTERNAL_SOURCE_GROUPS for group in source_groups
            )
            if internet_or_external:
                severity = "HIGH" if "mgmt" in destination_zones else "MEDIUM"
                add_finding(
                    severity,
                    "management-exposure",
                    rule_set,
                    rule_name,
                    f"Externally sourced management service exposure detected: {', '.join(management_services)}.",
                    "Restrict to VPN/jump-host sources and require short-lived approvals.",
                )

        exact_signature = (
            tuple(sorted(source_zones)),
            tuple(sorted(destination_zones)),
            tuple(sorted(source_groups)),
            tuple(sorted(destination_groups)),
            tuple(sorted(services)),
            action,
        )
        if exact_signature in exact_signature_seen:
            first_seen = exact_signature_seen[exact_signature]
            add_finding(
                "LOW",
                "duplicate-rule-logic",
                rule_set,
                rule_name,
                f"Rule has identical traffic logic to '{first_seen}'.",
                "Merge or remove duplicate logic to simplify policy maintenance.",
            )
        else:
            exact_signature_seen[exact_signature] = rule_name

        flow_signature = (
            tuple(sorted(source_zones)),
            tuple(sorted(destination_zones)),
            tuple(sorted(source_groups)),
            tuple(sorted(destination_groups)),
            tuple(sorted(services)),
        )
        prior_deny = deny_signatures_by_ruleset[rule_set].get(flow_signature)
        if allows_traffic and prior_deny:
            add_finding(
                "MEDIUM",
                "shadowed-rule",
                rule_set,
                rule_name,
                f"Potentially shadowed by earlier deny rule '{prior_deny}' in same rule set.",
                "Review rule ordering and remove dead or unreachable allow rules.",
            )
        if action == "deny":
            deny_signatures_by_ruleset[rule_set][flow_signature] = rule_name

    severity_counts = Counter(finding["severity"] for finding in findings)
    risky_rule_names = {
        finding["rule_name"]
        for finding in findings
        if finding["severity"] in {"HIGH", "MEDIUM"}
    }
    management_exposure_count = sum(1 for finding in findings if finding["category"] == "management-exposure")

    recommendations = []
    categories = {finding["category"] for finding in findings}
    if "overly-permissive" in categories or "broad-scope" in categories:
        recommendations.append("Enforce least-privilege patterns and disallow any-style groups by policy.")
    if "management-exposure" in categories:
        recommendations.append("Require MFA-backed VPN or bastion origin for management protocols.")
    if "shadowed-rule" in categories or "duplicate-rule-logic" in categories:
        recommendations.append("Introduce periodic rule de-duplication and order review in change workflows.")
    if not recommendations:
        recommendations.append("No high-risk patterns found; continue periodic control reviews.")

    return {
        "findings": findings,
        "summary": {
            "total_findings": len(findings),
            "high_severity": severity_counts.get("HIGH", 0),
            "medium_severity": severity_counts.get("MEDIUM", 0),
            "low_severity": severity_counts.get("LOW", 0),
            "risky_rules_count": len(risky_rule_names),
            "management_exposure_count": management_exposure_count,
        },
        "recommendations": recommendations,
    }


def rules_for_environment(policy_data: Dict[str, Any], environment: str) -> List[Dict[str, Any]]:
    """Return enabled rules applicable to a specific environment."""
    environment = environment.strip()
    env_doc = policy_data.get("environments", {}).get(environment, {})
    enabled_rule_sets = env_doc.get("enabled_rule_sets", list(policy_data.get("rules", {}).keys()))
    disabled_rules = set(_as_list(env_doc.get("disabled_rules")))
    results: List[Dict[str, Any]] = []

    for rule_set_name in enabled_rule_sets:
        rules = policy_data.get("rules", {}).get(rule_set_name, [])
        if not isinstance(rules, list):
            continue
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            if not rule.get("enabled", True):
                continue
            rule_name = str(rule.get("name", "")).strip()
            if rule_name in disabled_rules:
                continue
            scoped_envs = _as_list(rule.get("environments"))
            if scoped_envs and environment not in scoped_envs:
                continue
            result_rule = dict(rule)
            result_rule["_rule_set"] = rule_set_name
            results.append(result_rule)

    return results


def external_facing_services(policy_data: Dict[str, Any], environment: str | None = None) -> set:
    """Return services exposed from internet source zones."""
    if environment:
        candidate_rules = rules_for_environment(policy_data, environment)
    else:
        candidate_rules = [rule for _, _, rule in iter_rules(policy_data) if isinstance(rule, dict)]

    exposed_services = set()
    for rule in candidate_rules:
        if str(rule.get("action", "")).lower() != "allow":
            continue
        source_zones = set(_as_list(rule.get("source_zones")))
        if "internet" not in source_zones:
            continue
        for service in _as_list(rule.get("services")):
            exposed_services.add(service)
    return exposed_services


def summarize_policies(
    policy_data: Dict[str, Any],
    audit_result: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """Compute high-level policy metrics used by summary and report scripts."""
    all_rules = [rule for _, _, rule in iter_rules(policy_data) if isinstance(rule, dict)]
    total_rules = len(all_rules)

    source_zone_counter: Counter = Counter()
    destination_zone_counter: Counter = Counter()
    for rule in all_rules:
        source_zone_counter.update(_as_list(rule.get("source_zones")))
        destination_zone_counter.update(_as_list(rule.get("destination_zones")))

    rules_per_environment: Dict[str, int] = {}
    for env_name in policy_data.get("environments", {}):
        rules_per_environment[env_name] = len(rules_for_environment(policy_data, env_name))

    audit_summary = (audit_result or {}).get("summary", {})
    risky_rules_count = int(audit_summary.get("risky_rules_count", 0))
    management_exposure_count = int(audit_summary.get("management_exposure_count", 0))
    exposed_services = sorted(external_facing_services(policy_data))

    return {
        "total_rules": total_rules,
        "rules_per_zone": {
            "source": dict(sorted(source_zone_counter.items())),
            "destination": dict(sorted(destination_zone_counter.items())),
        },
        "rules_per_environment": dict(sorted(rules_per_environment.items())),
        "risky_rules_count": risky_rules_count,
        "management_exposure_count": management_exposure_count,
        "external_facing_services_count": len(exposed_services),
        "external_facing_services": exposed_services,
    }


def render_vendor_neutral_config(policy_data: Dict[str, Any], environment: str) -> str:
    """Create a vendor-neutral pseudo firewall config for the selected environment."""
    now_utc = dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
    rules = sorted(
        rules_for_environment(policy_data, environment),
        key=lambda item: int(item.get("priority", 9999)),
    )

    zones = sorted(policy_data.get("objects", {}).get("zones", []), key=lambda item: item.get("name", ""))
    services = sorted(policy_data.get("objects", {}).get("services", []), key=lambda item: item.get("name", ""))
    address_groups = sorted(
        policy_data.get("objects", {}).get("address_groups", []),
        key=lambda item: item.get("name", ""),
    )

    lines: List[str] = []
    lines.append("SECURITY POLICY AUTOMATION OUTPUT")
    lines.append(f"ENVIRONMENT: {environment}")
    lines.append(f"GENERATED_AT_UTC: {now_utc}")
    lines.append("")

    lines.append("ZONES")
    lines.append("-----")
    for zone in zones:
        lines.append(
            "zone {name} trust={trust} description=\"{desc}\"".format(
                name=zone.get("name", "unknown"),
                trust=zone.get("trust_level", "unspecified"),
                desc=str(zone.get("description", "")).replace('"', "'"),
            )
        )
    lines.append("")

    lines.append("SERVICES")
    lines.append("--------")
    for service in services:
        lines.append(
            "service {name} protocol={protocol} port={port} mgmt={mgmt}".format(
                name=service.get("name", "unknown"),
                protocol=service.get("protocol", "unknown"),
                port=service.get("port", "unknown"),
                mgmt=str(service.get("management", False)).lower(),
            )
        )
    lines.append("")

    lines.append("ADDRESS OBJECTS")
    lines.append("---------------")
    for group in address_groups:
        members = ",".join(_as_list(group.get("members")))
        lines.append(
            "address-group {name} owner={owner} members={members}".format(
                name=group.get("name", "unknown"),
                owner=group.get("owner", "unassigned"),
                members=members or "none",
            )
        )
    lines.append("")

    lines.append("SECURITY RULES")
    lines.append("--------------")
    for rule in rules:
        services_value = ",".join(_as_list(rule.get("services")))
        source_zones = ",".join(_as_list(rule.get("source_zones")))
        destination_zones = ",".join(_as_list(rule.get("destination_zones")))
        source_groups = ",".join(_as_list(rule.get("source_groups")))
        destination_groups = ",".join(_as_list(rule.get("destination_groups")))
        applications = ",".join(_as_list(rule.get("applications")))
        tags = ",".join(_as_list(rule.get("tags")))
        lines.append(
            "rule {priority} {name} action={action} src-zone={src_zone} src-group={src_group} "
            "dst-zone={dst_zone} dst-group={dst_group} service={services} app={apps} "
            "log={log} owner={owner} ruleset={rule_set} tags={tags}".format(
                priority=rule.get("priority", 9999),
                name=rule.get("name", "unnamed-rule"),
                action=rule.get("action", "unknown"),
                src_zone=source_zones or "none",
                src_group=source_groups or "none",
                dst_zone=destination_zones or "none",
                dst_group=destination_groups or "none",
                services=services_value or "none",
                apps=applications or "none",
                log=str(rule.get("log", False)).lower(),
                owner=rule.get("owner", "unassigned"),
                rule_set=rule.get("_rule_set", "unknown"),
                tags=tags or "none",
            )
        )

    return "\n".join(lines) + "\n"
