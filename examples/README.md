# ghcompliance Examples

This directory contains example compliance policies and usage patterns for ghcompliance.

## Directory Structure

```
examples/
├── policies/           # Sample compliance policies
│   ├── minimal.yaml           # Basic security baseline
│   ├── comprehensive.yaml     # Complete policy showing all controls
│   └── soc2-focused.yaml      # SOC 2 compliance mapping
└── README.md          # This file
```

## Sample Policies

### minimal.yaml

A lightweight baseline policy focused on essential security controls:
- Two-factor authentication requirement
- Secret scanning and push protection
- Dependabot vulnerability alerts

**Use case**: Quick security baseline for new organizations or projects.

**Example**:
```bash
# CLI scan with minimal policy
ghcompliance scan --org myorg --policy examples/policies/minimal.yaml

# GitHub App deployment
export POLICY_PATH=examples/policies/minimal.yaml
```

### comprehensive.yaml

Complete reference policy demonstrating all available compliance controls:

**Organization Controls**:
- Two-factor authentication
- Default member permissions
- Security manager teams

**Repository Controls**:
- Secret scanning and push protection
- Dependabot alerts
- CODEOWNERS enforcement
- Workflow permissions
- Fork PR security settings
- Repository rulesets

**Use case**: Reference for building custom policies, maximum security posture.

**Example**:
```bash
ghcompliance scan --org myorg --policy examples/policies/comprehensive.yaml
```

### soc2-focused.yaml

SOC 2 Type II compliance policy with control mappings to Trust Service Criteria:

**Mapped Controls**:
- **CC6.1** (Logical and Physical Access Controls): 2FA, fork PR approval
- **CC6.2** (Least Privilege): Default permissions, workflow permissions
- **CC6.3** (Authorization): CODEOWNERS requirement
- **CC6.6** (Security Manager Teams): Security oversight designation
- **CC6.7** (Secret Protection): Fork PR secrets protection
- **CC7.1** (Vulnerability Management): Dependabot alerts
- **CC7.2** (System Monitoring): Secret scanning, push protection
- **CC8.1** (Change Management): Repository rulesets

Each control includes tags mapping to specific SOC 2 criteria for audit evidence.

**Use case**: Organizations pursuing SOC 2 certification.

**Example**:
```bash
# Generate SARIF report for SOC 2 audit
ghcompliance scan --org myorg \
  --policy examples/policies/soc2-focused.yaml \
  --format sarif \
  --output soc2-compliance-report.sarif
```

## Policy Format

Policies are YAML files following the `ghcompliance/v1alpha1` API:

```yaml
apiVersion: ghcompliance/v1alpha1
kind: CompliancePolicy
metadata:
  name: my-policy
  description: "Custom compliance policy"
  labels:
    compliance-framework: "Custom"

spec:
  organization:
    # Organization-level controls
    two_factor_required:
      expected: true
      severity: high
      message: "MFA required for all members"
      tags:
        - access-control

  repository:
    # Repository-level controls
    secret_scanning:
      expected: true
      severity: critical
      message: "Secret scanning must be enabled"
```

## Severity Levels

Policies support four severity levels:
- **critical**: Immediate action required, high-risk exposure
- **high**: Important security control, should be addressed soon
- **medium**: Recommended best practice
- **low**: Nice to have, minimal risk

Severity levels determine:
1. SARIF report priority
2. GitHub Code Scanning alert severity
3. Dashboard/reporting classification

## Available Controls

### Organization Controls

| Control | Type | Description |
|---------|------|-------------|
| `two_factor_required` | bool | Require 2FA for all members |
| `default_member_permission` | string | Default repo permissions (read/write/admin/none) |
| `security_manager_teams` | min count | Number of security manager teams |

### Repository Controls

| Control | Type | Description |
|---------|------|-------------|
| `secret_scanning` | bool | GitHub secret scanning enabled |
| `push_protection` | bool | Push protection for secrets enabled |
| `dependabot_alerts` | bool | Dependabot vulnerability alerts enabled |
| `has_codeowners` | bool | CODEOWNERS file exists |
| `default_workflow_permissions` | string | Workflow permissions (read/write) |
| `fork_pr_workflow_permissions.*` | object | Fork PR workflow settings |
| `rulesets` | min count | Number of repository rulesets |

## Creating Custom Policies

### 1. Start with a Template

Copy one of the sample policies:
```bash
cp examples/policies/minimal.yaml my-org-policy.yaml
```

### 2. Customize Controls

Add or modify controls based on your requirements:
```yaml
spec:
  repository:
    secret_scanning:
      expected: true
      severity: critical
      message: "Our org requires secret scanning on all repos"
      tags:
        - internal-policy-sec-001
        - pci-dss:6.5.3  # Optional compliance mapping
```

### 3. Add Metadata

Tag controls for reporting and audit trails:
```yaml
metadata:
  name: acme-corp-security
  description: "ACME Corp baseline security policy"
  labels:
    compliance-framework: "Internal"
    version: "2025-Q1"
    owner: "security-team@acme.com"
```

### 4. Test the Policy

Run a scan to validate:
```bash
# Dry run to see what would be checked
ghcompliance scan --org test-org \
  --policy my-org-policy.yaml \
  --format text

# Generate report
ghcompliance scan --org test-org \
  --policy my-org-policy.yaml \
  --format sarif \
  --output compliance-report.sarif
```

## Policy Inheritance (Future)

> **Note**: Policy inheritance is planned for a future release.

The planned inheritance model will allow:
```yaml
spec:
  inherit:
    - examples/policies/minimal.yaml
  repository:
    # Override or extend inherited controls
    dependabot_alerts:
      severity: critical  # Upgrade from 'high' in minimal
```

## Best Practices

### Policy Organization

1. **Start Minimal**: Begin with basic controls, expand gradually
2. **Document Intent**: Use clear messages explaining *why* a control exists
3. **Tag for Audit**: Add tags for compliance frameworks and internal policies
4. **Version Control**: Track policy changes in git with clear commit messages

### Severity Guidelines

- **critical**: Controls preventing security incidents (secret exposure, credential theft)
- **high**: Important security controls (2FA, vulnerability scanning)
- **medium**: Operational security practices (CODEOWNERS, workflow permissions)
- **low**: Hygiene and best practices (documentation, naming conventions)

### Testing Policies

Test new policies on a subset of repos before org-wide rollout:
```bash
# Test on specific repos
ghcompliance scan --org myorg \
  --repos repo1,repo2,repo3 \
  --policy new-policy.yaml
```

### Policy Evolution

Track policy changes over time:
```bash
# Store historical policy snapshots
mkdir -p policies/archive
cp my-org-policy.yaml policies/archive/my-org-policy-$(date +%Y%m%d).yaml

# Compare policy coverage
diff -u policies/archive/my-org-policy-20250101.yaml my-org-policy.yaml
```

## Integration Examples

### CLI Usage

```bash
# Simple scan
ghcompliance scan --org myorg --policy examples/policies/minimal.yaml

# Generate SARIF for upload
ghcompliance scan --org myorg \
  --policy examples/policies/soc2-focused.yaml \
  --format sarif \
  --output report.sarif

# Filter to specific teams or repos
ghcompliance scan --org myorg \
  --team platform \
  --policy examples/policies/comprehensive.yaml
```

### GitHub App Deployment

Configure the ghcompliance GitHub App to use a specific policy:

```bash
# Set policy path environment variable
export POLICY_PATH=/config/policies/my-org-policy.yaml

# Or use GCS path
export POLICY_PATH=gs://my-bucket/policies/prod-policy.yaml

# Deploy to Cloud Run
gcloud run deploy ghcompliance \
  --image gcr.io/my-project/ghcompliance-app \
  --update-env-vars POLICY_PATH=${POLICY_PATH}
```

### CI/CD Integration

```yaml
# .github/workflows/compliance-check.yml
name: Compliance Check
on:
  schedule:
    - cron: '0 6 * * *'  # Daily at 6 AM

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install ghcompliance
        run: |
          # Build from source until binary releases are published.
          go install github.com/chainguard-sandbox/ghcompliance/cmd/ghcompliance@latest

      - name: Run compliance scan
        env:
          GH_TOKEN: ${{ secrets.GH_TOKEN }}
        run: |
          ghcompliance scan \
            --org ${{ github.repository_owner }} \
            --policy examples/policies/comprehensive.yaml \
            --format sarif \
            --output compliance-report.sarif

      - name: Upload SARIF to Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: compliance-report.sarif
```

## Troubleshooting

### Policy Not Loading

**Error**: `failed to load policy: no such file`

**Solution**: Use absolute paths or paths relative to execution directory:
```bash
# Absolute path
ghcompliance scan --policy /full/path/to/policy.yaml

# Relative to working directory
cd /project/root
ghcompliance scan --policy examples/policies/minimal.yaml
```

### Validation Errors

**Error**: `invalid policy: unknown field 'xyz'`

**Solution**: Check the [comprehensive.yaml](policies/comprehensive.yaml) for valid field names and structure.

### No Violations Detected

**Scenario**: Policy scan shows all passing but you expected failures.

**Debug**:
1. Verify policy is loading correctly: check logs for "policy loaded"
2. Confirm control names match documented controls
3. Check `expected` values are correct (true/false logic)
4. Verify severity thresholds if filtering reports

## Additional Resources

- **Policy Schema**: See [policy package docs](../internal/policy/README.md)
- **Control Reference**: Full control catalog in [CONTROLS.md](../docs/CONTROLS.md)
- **GitHub App Setup**: [App setup guide](../docs/GITHUB_APP_SETUP.md)
- **SARIF Format**: [SARIF v2.1.0 specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

## Contributing

To add new example policies:
1. Create policy file in `examples/policies/`
2. Add entry to this README with use case and example
3. Test with: `make check` and manual scan validation
4. Submit PR with policy and documentation

For questions or issues, see [CONTRIBUTING.md](../CONTRIBUTING.md).
