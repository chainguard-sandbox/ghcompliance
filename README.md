# ghcompliance

Audit GitHub org and repo security settings against custom YAML policies.

Unlike [OpenSSF Scorecard](https://github.com/ossf/scorecard) (hardcoded checks) or
[Allstar](https://github.com/ossf/allstar) (a settings enforcer), ghcompliance lets you
define what "compliant" means for your org, produce SARIF evidence for GitHub Code Scanning,
and snapshot state for offline re-evaluation — without modifying any settings.

[![CI](https://github.com/chainguard-sandbox/ghcompliance/actions/workflows/tests.yml/badge.svg)](https://github.com/chainguard-sandbox/ghcompliance/actions/workflows/tests.yml)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

---

## What it checks

| Control | Org | Repo |
|---------|:---:|:----:|
| Two-factor authentication required | ✓ | |
| Default member permission | ✓ | |
| Security manager teams | ✓ | |
| Secret scanning enabled | | ✓ |
| Push protection enabled | | ✓ |
| Dependabot alerts enabled | | ✓ |
| CODEOWNERS file present | | ✓ |
| SHA pinning required for Actions | | ✓ |
| Default workflow permissions | | ✓ |
| Fork PR workflow permissions | | ✓ |
| Repository rulesets | | ✓ |

Each rule maps to custom severity, message, and optional compliance framework tags
(NIST-800-171, SOC 2, ISO-27001, etc.) that flow through to SARIF findings.

---

## Installation

Requires Go 1.25+.

```bash
git clone https://github.com/chainguard-sandbox/ghcompliance
cd ghcompliance
make build        # produces ./bin/ghcompliance
```

### Token

The tool requires a GitHub token with read access to org and repo settings:

```bash
export GH_TOKEN=$(gh auth token)   # or set GH_TOKEN to a PAT
```

Required permissions: `admin:org` (read), `repo` (read), and for GHAS features
(`secret_scanning`, `dependabot_alerts`): the token must belong to an org member
with visibility into security settings.

> **Note**: Inventory files and SARIF reports contain org security posture data
> (private repo names, vulnerability counts, security setting states). Treat them
> as confidential — they are excluded from git by `.gitignore` by default.

---

## Usage

### Scan against a policy (SARIF output)

```bash
# Scan entire org
ghcompliance scan ORGNAME policy.yaml > report.sarif

# Scan specific repos
ghcompliance scan ORG/REPO1 ORG/REPO2 policy.yaml > report.sarif

# Scan with built-in defaults (no policy file needed)
ghcompliance scan ORGNAME > report.sarif
```

SARIF output goes to stdout. Redirect to a file or pipe directly into
`github/codeql-action/upload-sarif` to surface findings in GitHub Code Scanning.

### Capture an inventory snapshot (JSON output)

```bash
# Snapshot entire org (org settings + all repos)
ghcompliance inventory ORGNAME > inventory.json

# Snapshot specific repos
ghcompliance inventory ORG/REPO1 ORG/REPO2 > inventory.json
```

Inventory files record the actual state of settings at a point in time, independent
of any policy. Re-evaluate a snapshot against a different policy without hitting the
GitHub API again:

```bash
ghcompliance scan inventory.json policy.yaml > report.sarif
```

---

## Policy format

```yaml
apiVersion: ghcompliance/v1alpha1
kind: CompliancePolicy
metadata:
  name: my-org-defaults
  organization: my-org

spec:
  organization:
    two_factor_required:
      required: true
      severity: high
      message: "2FA must be enabled for all org members"
      compliance_frameworks:
        SOC2: ["CC6.1"]
        NIST-800-171: ["03.05.03"]

  repository:
    secret_scanning:
      required: true
      severity: critical
      message: "Secret scanning must be enabled to detect exposed credentials"
      compliance_frameworks:
        SOC2: ["CC7.2"]
```

`compliance_frameworks` tags appear as properties on each SARIF finding, making it
straightforward to filter findings by framework during an audit.

See [`examples/policies/`](examples/policies/) for ready-to-use policies:
`minimal.yaml`, `comprehensive.yaml`, `soc2-focused.yaml`, `org-defaults.yaml`,
and `repo-override.yaml`.

**Rule types:**

| Kind | Field | Used by |
|------|-------|---------|
| Bool | `required: true/false` | `secret_scanning`, `two_factor_required`, … |
| String | `allowed_values: [...]` | `default_member_permission`, `default_workflow_permissions` |
| Count | `min_count: N` | `security_manager_teams`, `rulesets` |

The strict YAML decoder rejects unknown field names at load time, so typos
(`expected:` instead of `required:`) fail loudly rather than silently.

---

## CI/CD integration

```yaml
# .github/workflows/compliance.yml
name: Compliance Scan
on:
  schedule:
    - cron: '0 6 * * *'

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - run: make build
      - name: Scan
        env:
          GH_TOKEN: ${{ secrets.GH_TOKEN }}
        run: |
          ./bin/ghcompliance scan ${{ github.repository_owner }} \
            examples/policies/comprehensive.yaml \
            > compliance-report.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: compliance-report.sarif
```

---

## Development

Prerequisites: Go 1.25+, golangci-lint v2.

```bash
make build       # build binary
make check       # fmt, vet, lint, test (with race detector)
make check-full  # check + govulncheck
```

Architecture: `internal/collector/` (GitHub API) → `internal/policy/` (YAML load + evaluation)
→ `internal/report/` (SARIF generation). See [`docs/spec/`](docs/spec/) for the load-bearing
design specs; property tests pin the invariants defined there.

---

## License

[Apache 2.0](LICENSE) — Copyright 2026 Chainguard, Inc.
