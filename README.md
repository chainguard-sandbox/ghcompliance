# ghcompliance

GitHub compliance scanning tool for auditing org/repo security settings against policies.

## Features

- **Inventory Snapshots** - Capture point-in-time snapshots of GitHub settings for audit evidence
- **Policy Evaluation** - Validate settings against YAML policy definitions
- **SARIF Output** - Generate SARIF v2.1.0 reports for GitHub Code Scanning integration
- **Warnings Metadata** - Track permission issues and API errors in JSON output
- **Compliance Frameworks** - Map policies to NIST-800-171, SOC2, ISO-27001, etc.

## Usage

### Scan against policy (SARIF output)
```bash
# Scan entire org with sensible defaults
GH_TOKEN=$(gh auth token) ./bin/ghcompliance scan ORGNAME > report.sarif

# Scan with custom policy
GH_TOKEN=$(gh auth token) ./bin/ghcompliance scan ORGNAME policy.yaml > report.sarif

# Scan specific repositories
GH_TOKEN=$(gh auth token) ./bin/ghcompliance scan ORG/REPO1 ORG/REPO2 policy.yaml > report.sarif

# Scan from previously captured inventory file
./bin/ghcompliance scan inventory.json policy.yaml > report.sarif
```

If no policy file is provided, sensible security defaults are used (secret scanning, push protection, workflow permissions, etc.).

### Inventory snapshot (JSON output)
```bash
# Capture entire org inventory (org settings + all repos)
GH_TOKEN=$(gh auth token) ./bin/ghcompliance inventory ORGNAME > inventory.json

# Capture org settings + specific repos
GH_TOKEN=$(gh auth token) ./bin/ghcompliance inventory ORG/REPO1 ORG/REPO2 > inventory.json
```

The inventory command captures point-in-time snapshots of GitHub settings for audit purposes, independent of any policy interpretation. Org settings are always collected (repos can inherit org policies). Inventory files can be evaluated later with `scan`.

## Policy Example

```yaml
# examples/policies/org-defaults.yaml
apiVersion: github.com/chainguard-sandbox/ghcompliance/v1alpha1
kind: CompliancePolicy
metadata:
  name: my-org-defaults
  organization: my-org

spec:
  repository:
    secret_scanning:
      required: true
      severity: critical
      compliance_frameworks:
        NIST-800-171: ["03.14.01"]
        SOC2: ["CC6.1"]
```

## Development

```bash
# Build
make build

# Run all checks (fmt, vet, lint, test, nilaway)
make check

# Run with full security checks
make check-full
```
