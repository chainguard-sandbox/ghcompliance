# ghcompliance

GitHub App for auditing and validating GitHub org/repo controls against policies.

## Features

- **Control Collection** - Collect org and repo security settings via GitHub API
- **Policy Evaluation** - Validate controls against YAML policy definitions
- **SARIF Output** - Generate SARIF v2.1.0 reports for GitHub Code Scanning
- **Warnings Metadata** - Track permission issues and API errors in JSON output
- **Compliance Frameworks** - Map policies to NIST-800-171, SOC2, ISO-27001, etc.

## Usage

### Scan entire organization (org + all repos)
```bash
GH_TOKEN=$(gh auth token) ./bin/ghcompliance scan-org ORGNAME > scan.json
```

### Test control collection
```bash
# Org-level controls
GH_TOKEN=$(gh auth token) ./bin/ghcompliance test-org ORGNAME

# Repo-level controls
GH_TOKEN=$(gh auth token) ./bin/ghcompliance test-repo ORG/REPO
```

### Evaluate against policy
```bash
# Evaluate org
GH_TOKEN=$(gh auth token) ./bin/ghcompliance test-evaluate-org ORGNAME examples/policies/org-defaults.yaml

# Evaluate repo
GH_TOKEN=$(gh auth token) ./bin/ghcompliance test-evaluate-repo ORG/REPO examples/policies/org-defaults.yaml
```

### Generate SARIF report
```bash
GH_TOKEN=$(gh auth token) ./bin/ghcompliance test-sarif ORG/REPO examples/policies/org-defaults.yaml > report.sarif
```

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
