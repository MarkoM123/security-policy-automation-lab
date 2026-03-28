# Interview Notes

## 30-Second Pitch

"I built `security-policy-automation-lab` to show how firewall/security policy management can move from manual changes to policy-as-code. The project validates policy definitions, audits for risky patterns, generates vendor-neutral config artifacts, and exports review-ready reports. I also modeled repeatable environment provisioning with Terraform to demonstrate DevSecOps workflow thinking."

## Engineering Problem Solved

### Typical problem

- Security rules are often edited manually and inconsistently.
- Changes can bypass validation and expose management interfaces.
- Reviewing policy quality across environments is hard without standardized outputs.

### What this project demonstrates

- A structured source of truth for zones, services, address groups, and rules.
- Automated validation for schema/reference integrity before deployment.
- Security-aware linting to surface risk early.
- Deterministic outputs (config + reports) for review processes.

## Why It Matters for DevSecOps / Security Engineering Roles

- Shows policy-as-code implementation, not just infrastructure automation.
- Demonstrates defensive thinking (least privilege, management exposure checks).
- Creates practical artifacts that map to real change-control workflows.
- Highlights ability to build reusable tooling and modular IaC.

## Design Decisions to Discuss

1. **Vendor-neutral policy model**
   - Chosen to keep logic portable and interview-friendly.
   - Easier to map to multiple firewall/cloud control planes later.

2. **Shared Python policy engine**
   - Centralizes parsing/validation/audit logic.
   - Keeps CLI tools consistent and easier to extend.

3. **Environment-aware rule selection**
   - Supports real-world variation across dev/staging/prod.
   - Includes per-environment disabled rule handling.

4. **Terraform as modeling layer**
   - Simulates repeatable environment provisioning without requiring vendor access.
   - Demonstrates module design, variable typing, locals, and outputs.

## Tradeoffs and Limitations

- Audit logic is heuristic-based, not a full packet-flow simulator.
- Shadowing detection is intentionally simple for readability.
- No direct firewall API deployment in this version.
- Policy lifecycle controls (approval chain, expiration enforcement) are documented but not yet automated.

## Practical Improvements You Can Mention

- Add CI gates to fail pull requests on high-severity findings.
- Add expiration enforcement (`expires_on`) and ownership SLA checks.
- Add drift detection against live firewall/cloud policy APIs.
- Add signed approvals and immutable change records.
- Add richer policy tests (expected allow/deny outcomes for traffic scenarios).

## Interview Q&A Prompts

### "How would you productionize this?"

- Add CI/CD checks, integrate ticket metadata, and connect to deployment APIs in a controlled pipeline.
- Add unit tests for validation/audit rules.
- Add policy versioning strategy and change rollback process.

### "How do you handle false positives in audits?"

- Keep checks configurable by severity and policy tags.
- Tune findings with rule-level exceptions that require owner + expiry.
- Track exception debt in reports and enforce reapproval windows.

### "What impact does this have?"

- Fewer manual mistakes, faster review cycles, and clearer evidence for governance/security teams.
