# Validation and Audit Rules

## Validation Checks (`validate_policies.py`)

The validation stage focuses on correctness and deployability.

### Structural checks

- Required directories and YAML files must exist.
- YAML root objects must be mappings.
- Object sections (`zones`, `services`, `address_groups`, `applications`) must be lists.
- Rule sections must contain valid rule mappings.

### Required field checks

- Object entries must include required metadata fields.
- Rule entries must include core fields (`name`, `source/destination`, `services`, `action`, etc.).
- Environment files must include environment metadata and enabled rule sets.

### Reference integrity checks

- Source/destination zones must reference known zones.
- Services must exist in service catalog.
- Address groups must exist in address group catalog.
- Applications must exist in application catalog.
- Rule environment scopes must reference known environments.

### Policy hygiene checks

- Duplicate rule names are rejected globally.
- Duplicate object names are rejected within each object section.
- Invalid actions are rejected (allowed values: `allow`, `deny`).
- Malformed list fields are flagged.

## Audit Checks (`audit_rules.py`)

The audit stage focuses on security posture and review quality.

### Risk and linting logic

- Overly permissive rules (`any -> any`) are flagged as high risk.
- Broad scope rules using any-style address groups are flagged.
- Missing descriptions and missing owners are flagged.
- Exposed management services (for example `ssh`, `ldap`) from external sources are flagged.
- Duplicate rule logic is detected.
- Basic shadowed rule simulation is performed (allow after prior matching deny).
- Broad multi-zone matrix rules are flagged for maintainability risk.

### Why these checks matter

- Supports least-privilege enforcement.
- Reduces accidental overexposure of management paths.
- Improves accountability and operational ownership.
- Catches dead or redundant policy entries before deployment.
- Produces actionable findings for pre-change reviews.
