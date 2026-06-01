# ghcompliance Examples

Example compliance policies for ghcompliance.

## Directory Structure

```
examples/
└── policies/
    ├── minimal.yaml        # Basic security baseline
    ├── comprehensive.yaml  # All available controls (reference)
    ├── soc2-focused.yaml   # SOC 2 Trust Service Criteria mapping
    ├── cra-focused.yaml    # EU Cyber Resilience Act (CRA) mapping
    ├── org-defaults.yaml   # Org-level default policy
    └── repo-override.yaml  # Per-repo policy override
```

---

## Quick Start

```bash
export GH_TOKEN=ghp_...

# Scan an org with a policy (SARIF to stdout)
ghcompliance scan myorg examples/policies/minimal.yaml > report.sarif

# Scan specific repos
ghcompliance scan myorg/repo1 myorg/repo2 examples/policies/comprehensive.yaml > report.sarif

# Two-step: capture inventory, then evaluate offline
ghcompliance inventory myorg > inventory.json
ghcompliance scan inventory.json examples/policies/soc2-focused.yaml > report.sarif
```

| I want to... | Command |
|--------------|---------|
| Scan entire org | `ghcompliance scan myorg policy.yaml > report.sarif` |
| Scan specific repos | `ghcompliance scan myorg/r1 myorg/r2 policy.yaml > report.sarif` |
| Use built-in defaults | `ghcompliance scan myorg > report.sarif` |
| Capture a snapshot | `ghcompliance inventory myorg > inventory.json` |
| Evaluate from snapshot | `ghcompliance scan inventory.json policy.yaml > report.sarif` |
| Upload to Code Scanning | pipe SARIF into `github/codeql-action/upload-sarif` |

---

## Sample Policies

### minimal.yaml

Lightweight baseline — 2FA, secret scanning, push protection, Dependabot.

**Use case**: Quick security baseline for a new org.

```bash
ghcompliance scan myorg examples/policies/minimal.yaml > report.sarif
```

### comprehensive.yaml

All available controls. Use as a reference when building custom policies.

```bash
ghcompliance scan myorg examples/policies/comprehensive.yaml > report.sarif
```

### soc2-focused.yaml

Controls mapped to SOC 2 Type II Trust Service Criteria (CC6.x, CC7.x, CC8.1).
Each rule's `message` includes the SOC 2 criterion for audit evidence.

```bash
ghcompliance scan myorg examples/policies/soc2-focused.yaml > soc2-report.sarif
```

### cra-focused.yaml

Controls mapped to the EU Cyber Resilience Act (EU 2024/2847), specifically
Annex I essential requirements and Art. 13 manufacturer obligations. Covers
access control (`ANNEX I(2)(c)`), secure-by-default (`ANNEX I(2)(b)`),
vulnerability management (`ANNEX I Part II(2)`), attack surface reduction
(`ANNEX I(2)(i)`), and third-party component due diligence (`Art.13(5)`).

```bash
ghcompliance scan myorg examples/policies/cra-focused.yaml > cra-report.sarif
```

### org-defaults.yaml / repo-override.yaml

Demonstrate the org-defaults + per-repo-override model. Copy and customize:

```bash
cp examples/policies/org-defaults.yaml my-org-policy.yaml
cp examples/policies/repo-override.yaml my-repo-override.yaml
```

---

## Policy Format

```yaml
apiVersion: ghcompliance/v1alpha1
kind: CompliancePolicy        # or CompliancePolicyOverride for per-repo
metadata:
  name: my-policy
  organization: my-org        # organization or repository is required

spec:
  organization:
    two_factor_required:
      required: true
      severity: high
      message: "MFA required for all members"

  repository:
    secret_scanning:
      required: true
      severity: critical
      message: "Secret scanning must be enabled"
```

**Rule types:**

| Rule kind | Key field | Example |
|-----------|-----------|---------|
| Bool | `required: true/false` | `secret_scanning`, `two_factor_required` |
| String | `allowed_values: [...]` | `default_member_permission`, `default_workflow_permissions` |
| Count | `min_count: N` | `security_manager_teams`, `rulesets` |

The strict YAML decoder rejects unknown field names, so a typo (`expected:` instead of `required:`) fails at load time with a clear error.

---

## Available Controls

### Organization Controls

| Control | Rule type | Description |
|---------|-----------|-------------|
| `two_factor_required` | bool | Require 2FA for all members |
| `default_member_permission` | string | Default repo permission (`read`/`write`/`admin`/`none`) |
| `member_can_create_repos` | bool | Whether members may create repositories |
| `member_can_fork_private_repos` | bool | Whether members may fork private/internal repos |
| `web_commit_signoff_required` | bool | Require sign-off on web commits org-wide |
| `security_manager_teams` | count | Minimum number of security manager teams |
| `secret_scanning_enabled_for_new_repos` | bool | Secret scanning on by default for new repos |
| `secret_scanning_push_protection_enabled_for_new_repos` | bool | Push protection on by default for new repos |
| `dependabot_alerts_enabled_for_new_repos` | bool | Dependabot alerts on by default for new repos |
| `dependabot_security_updates_enabled_for_new_repos` | bool | Dependabot security updates on by default for new repos |
| `dependency_graph_enabled_for_new_repos` | bool | Dependency graph on by default for new repos |
| `advanced_security_enabled_for_new_repos` | bool | Advanced Security on by default for new repos |

### Repository Controls

| Control | Rule type | Description |
|---------|-----------|-------------|
| `secret_scanning` | bool | GitHub secret scanning enabled |
| `push_protection` | bool | Push protection for secrets |
| `dependabot_alerts` | bool | Dependabot vulnerability alerts |
| `advanced_security` | bool | GitHub Advanced Security enabled |
| `web_commit_signoff` | bool | Require sign-off on web commits |
| `has_codeowners` | bool | CODEOWNERS file present |
| `sha_pinning_required` | bool | GitHub Actions must use SHA-pinned actions |
| `default_workflow_permissions` | string | Workflow token permission (`read`/`write`) |
| `fork_pr_workflow_permissions` | object | Fork PR workflow settings (see below) |
| `branch_protection` | object | Branch protection requirements (see below) |
| `rulesets` | count | Minimum number of repository rulesets |
| `alerts` | object | Maximum open alert counts (see below) |

#### Fork PR Workflow Permissions

```yaml
fork_pr_workflow_permissions:
  require_approval_for_fork_pr_workflows:
    required: true
    severity: high
  send_write_tokens_to_workflows:
    required: false
    severity: high
  send_secrets_and_variables:
    required: false
    severity: critical
```

#### Branch Protection

```yaml
branch_protection:
  required_approving_review_count:
    min_count: 1
    severity: high
  require_code_owner_reviews:
    required: true
    severity: medium
  dismiss_stale_reviews:
    required: true
    severity: low
  enforce_admins:
    required: true
    severity: medium
  require_linear_history:
    required: false
    severity: low
  allow_force_pushes:
    required: false
    severity: high
  allow_deletions:
    required: false
    severity: high
```

#### Alert Thresholds

```yaml
alerts:
  secret_scanning:
    max_open: 0
    severity: critical
  dependabot:
    max_open_critical: 0
    max_open_high: 0
    max_open_medium: 5
    severity: high
```

---

## Severity Levels

- **critical**: Immediate risk — secret exposure, credential theft
- **high**: Important control — 2FA, vulnerability scanning
- **medium**: Operational security — CODEOWNERS, workflow permissions
- **low**: Best practice hygiene

Severity maps directly to SARIF `level` and GitHub Code Scanning alert priority.

---

## Creating Custom Policies

1. Copy a template:
   ```bash
   cp examples/policies/minimal.yaml my-org-policy.yaml
   ```

2. Edit controls. The strict decoder will reject typos at load time:
   ```bash
   ghcompliance scan test-org my-org-policy.yaml
   ```

3. Iterate until the SARIF output reflects your intent, then commit `my-org-policy.yaml` to your `.github` repo or a dedicated config repo.

---

## CI/CD Integration

```yaml
# .github/workflows/compliance.yml
name: Compliance Scan
on:
  schedule:
    - cron: '0 6 * * *'

# Least privilege: grant only what the job uses.
permissions: {}

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read          # actions/checkout
      security-events: write  # upload SARIF to Code Scanning
    steps:
      # Actions are pinned to a commit SHA (with a version comment) so a
      # compromised or retagged release cannot silently change behavior.
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2

      - uses: actions/setup-go@7a3fe6cf4cb3a834922a1244abfce67bcef6a0c5 # v6.2.0
        with:
          go-version-file: go.mod

      - name: Build ghcompliance
        run: go build -o ghcompliance ./cmd/ghcompliance

      - name: Run compliance scan
        # exit 0 = clean, exit 1 = violations found, exit 2 = tool error.
        # continue-on-error so the upload step always runs and SARIF is visible
        # in Code Scanning even when violations are present.
        continue-on-error: true
        id: scan
        env:
          GH_TOKEN: ${{ secrets.GH_TOKEN }}
        run: |
          ./ghcompliance scan ${{ github.repository_owner }} \
            examples/policies/comprehensive.yaml \
            > compliance-report.sarif

      - name: Upload to Code Scanning
        # continue-on-error: upload fails on private repos without GHAS.
        # if: always() ensures this runs even when the scan step found violations.
        if: always()
        continue-on-error: true
        uses: github/codeql-action/upload-sarif@03e4368ac7daa2bd82b3e85262f3bf87ee112f57 # v3
        with:
          sarif_file: compliance-report.sarif

      - name: Fail job if violations found
        # Re-surface exit 1 as a job failure after the upload completes.
        if: steps.scan.outcome == 'failure'
        run: exit 1
```

---

## Troubleshooting

**`field <name> not found in type policy.<Type>`** — The strict YAML decoder rejects
unrecognized fields (e.g. a typo like `expected:` instead of `required:`). The error
names the offending line and field; check
[comprehensive.yaml](policies/comprehensive.yaml) for valid field names.

**`expected: true` not recognized** — Bool rules use `required: true/false`, not `expected`.
String rules use `allowed_values: [...]`. Count rules use `min_count: N`.

**Scan shows no violations but you expected some** — Verify the control name is spelled
correctly and that the `required`/`allowed_values`/`min_count` value matches the failing
condition. Log output (stderr) shows which controls were evaluated.
