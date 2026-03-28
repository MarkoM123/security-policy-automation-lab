# Architecture

## Objective

`security-policy-automation-lab` models a defensive policy-as-code workflow for network/security policy operations.

## Components

1. **Policy source of truth (`policies/`)**
   - `objects/`: reusable entities (zones, services, address groups, applications)
   - `environments/`: environment metadata and enable/disable controls
   - `rules/`: inbound, outbound, and east-west policy rules

2. **Automation scripts (`scripts/`)**
   - `validate_policies.py`: schema/reference integrity checks
   - `audit_rules.py`: security linting and risk detection
   - `generate_config.py`: vendor-neutral firewall-style config output
   - `policy_summary.py`: rule volume and risk metrics
   - `export_report.py`: markdown report generation
   - `policy_engine.py`: shared library used by all scripts

3. **Generated artifacts (`generated/`)**
   - `config_output/`: pseudo firewall config exports
   - `reports/`: markdown and JSON audit/report outputs
   - `summaries/`: JSON summary metrics

4. **Infrastructure-as-code modeling (`terraform/`)**
   - Root module defines environment inputs and calls reusable module
   - `modules/security_environment` simulates provisioned policy objects using `terraform_data`

## Data Flow

1. Load structured YAML policies.
2. Validate object/rule integrity and references.
3. Audit for risky policy patterns.
4. Generate config and reporting artifacts.
5. Optionally model environment metadata with Terraform for repeatable IaC workflows.

## Security Focus

- Defensive only (no exploit, malware, or offensive logic).
- Emphasizes least privilege and policy hygiene.
- Supports reviewable, deterministic outputs for governance and change control.
