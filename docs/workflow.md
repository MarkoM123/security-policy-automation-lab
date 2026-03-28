# Workflow

## End-to-End Process

1. **Define policy objects**
   - Update zones, services, address groups, and applications in `policies/objects/`.

2. **Define environment metadata**
   - Configure environment defaults and rule set usage in `policies/environments/*.yaml`.

3. **Define rule sets**
   - Add inbound, outbound, and east-west rules in `policies/rules/`.
   - Include owner, description, and scoped environments for each rule.

4. **Validate**
   - Run:
     ```bash
     python scripts/validate_policies.py
     ```
   - Resolve schema errors, missing references, duplicate names, or invalid actions.

5. **Audit**
   - Run:
     ```bash
     python scripts/audit_rules.py --output generated/reports/audit_findings.json
     ```
   - Review broad rules, management exposure, duplicates, and shadowing signals.

6. **Generate config**
   - Run:
     ```bash
     python scripts/generate_config.py --environment staging
     ```
   - Inspect generated pseudo-config in `generated/config_output/`.

7. **Generate metrics and report**
   - Run:
     ```bash
     python scripts/policy_summary.py
     python scripts/export_report.py --environment staging
     ```
   - Attach outputs to review tickets or internal change discussions.

8. **Terraform environment modeling (optional)**
   - Run:
     ```bash
     cd terraform
     terraform init
     terraform plan -var-file=terraform.tfvars.example
     ```
   - Use module outputs to review repeatable environment metadata.
