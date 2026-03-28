# Policy Design

## Design Goals

- Keep policies readable and version-controlled (YAML or JSON-compatible YAML).
- Separate reusable objects from rule logic.
- Support multi-environment governance with minimal duplication.
- Preserve enough metadata for review and accountability.

## Object Model

### Zones (`objects/zones.yaml`)

Defines trust boundaries such as `internet`, `dmz`, `app`, `db`, `mgmt`, `vpn`, and `user_lan`.

### Services (`objects/services.yaml`)

Defines protocol/port service objects like `https`, `ssh`, `dns`, `ntp`, `mysql`, `ldap`, and `api_https`.

### Address Groups (`objects/address_groups.yaml`)

Defines reusable network groups (for example `web_servers`, `admin_hosts`, `external_partners`) with ownership metadata and member CIDRs.

### Applications (`objects/applications.yaml`)

Defines logical services (for example `customer_portal`, `internal_admin`) and ties them to zones + required services.

## Environment Model

`policies/environments/*.yaml` controls:

- environment name and description
- policy owner
- default action (`deny` / `allow`)
- enabled rule sets
- disabled rules (per-environment exceptions)
- approval metadata

## Rule Model

Each rule includes:

- `name` (globally unique)
- `description`
- `owner`
- `source_zones` and `destination_zones`
- `source_groups` and `destination_groups`
- `services`
- `applications`
- `action` (`allow` or `deny`)
- `priority`
- `log`
- `enabled`
- `environments`
- optional `tags`

This model is intentionally vendor-neutral so it can be adapted to firewall APIs, cloud network controls, or policy engines later.
