# Security Policy Automation Report (dev)

- Generated at (UTC): 2026-03-28T21:30:15Z
- Environment analyzed: `dev`
- Policy owner: `devsecops-team`
- Default action: `deny`

## Validation Status

- Validation passed: **True**
- Errors: **0**
- Warnings: **0**

## Environment Rule Coverage

- Active rules in environment: **14**
- Total rule catalog size: **16**
- Risky rules (global): **5**
- Management exposures (global): **1**

## Audit Findings

- Findings for `dev`: **5**
- High severity: **1**
- Medium severity: **4**
- Low severity: **0**

| Severity | Category | Rule | Rule Set | Detail |
|---|---|---|---|---|
| MEDIUM | broad-scope | allow-internet-to-customer-portal-https | inbound_rules | Rule uses broad source/destination coverage via any-style address groups. |
| HIGH | management-exposure | allow-dev-temporary-ops-ssh | inbound_rules | Externally sourced management service exposure detected: ssh. |
| MEDIUM | broad-scope | allow-user-lan-web-and-dns | outbound_rules | Rule uses broad source/destination coverage via any-style address groups. |
| MEDIUM | broad-scope | allow-app-to-external-ntp | outbound_rules | Rule uses broad source/destination coverage via any-style address groups. |
| MEDIUM | broad-scope | allow-dmz-to-external-dns | outbound_rules | Rule uses broad source/destination coverage via any-style address groups. |

## Risky Patterns

- `broad-scope`
- `management-exposure`

## Recommendations

- Enforce least-privilege patterns and disallow any-style groups by policy.
- Require MFA-backed VPN or bastion origin for management protocols.
- Introduce periodic rule de-duplication and order review in change workflows.
