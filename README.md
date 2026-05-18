# ghcompliance

GitHub organizations expose many security settings — some governing the organization
itself, others controlling individual repositories. Most teams don't have a repeatable
way to know whether those settings match their security policy — or to produce evidence
that they did at a point in time. This tool captures ~50 of the most security-critical
ones and checks them against a policy you write. It never changes any setting.

[![CI](https://github.com/chainguard-sandbox/ghcompliance/actions/workflows/tests.yml/badge.svg)](https://github.com/chainguard-sandbox/ghcompliance/actions/workflows/tests.yml)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

[OpenSSF Scorecard](https://github.com/ossf/scorecard) grades OSS project hygiene
(code review culture, signed releases, fuzzing) with hardcoded checks.
[Allstar](https://github.com/ossf/allstar) enforces settings by mutating them.
ghcompliance does neither: it is a read-only auditor against a policy you control.

## What it checks

Org-level: 2FA enforcement, default member permission, security manager teams, fine-grained PAT policy.

Repo-level: secret scanning, push protection, Dependabot alerts, SHA pinning required for Actions, default workflow permissions, fork PR workflow permissions (4 sub-settings), rulesets count, CODEOWNERS presence, open alert counts (secret scanning / Dependabot / code scanning) by severity.

## Installation

No binary releases yet. Requires Go 1.25+:

```bash
git clone https://github.com/chainguard-sandbox/ghcompliance
cd ghcompliance
make build        # produces ./bin/ghcompliance
export GH_TOKEN=$(gh auth token)   # or a classic/fine-grained PAT
```

Token needs read access to org and repo settings. For GHAS features (secret scanning,
Dependabot), the token must belong to an org member with security-setting visibility.

> Inventory files and SARIF reports contain security posture data (private repo names,
> vulnerability counts, setting states). Treat them as confidential.

## Two commands

**`inventory ORGNAME [ORG/REPO ...]`** — records actual setting values to JSON on stdout. No policy involved.

**`scan {ORGNAME | ORG/REPO ... | inventory.json} policy.yaml`** — evaluates settings against a policy, writes SARIF to stdout. Accepts a live org, named repos, or a prior inventory snapshot.

The split is intentional: one snapshot, many policy evaluations, zero redundant API calls.

## Policy format

Three rule kinds:

| Kind   | Field                   | Controls                                                 |
|--------|-------------------------|----------------------------------------------------------|
| Bool   | `required: true\|false` | `two_factor_required`, `secret_scanning`, ...            |
| String | `allowed_values: [...]` | `default_member_permission`, `default_workflow_permissions` |
| Count  | `min_count: N`          | `security_manager_teams`, `rulesets`                     |

Each rule carries `severity` (critical / high / medium / low / info), `message`, and an optional `compliance_frameworks` map. Framework tags appear as properties on SARIF findings. Unknown field names are rejected at load time.

```yaml
apiVersion: ghcompliance/v1alpha1
kind: CompliancePolicy
metadata:
  name: example
  organization: my-org
spec:
  organization:
    two_factor_required:
      required: true
      severity: high
      message: "2FA must be enforced org-wide"
      compliance_frameworks:
        SOC2: ["CC6.1"]
        NIST-800-171: ["03.05.03"]
  repository:
    secret_scanning:
      required: true
      severity: critical
      message: "Secret scanning must be enabled"
```

Starting points: [`examples/policies/`](examples/policies/) contains `minimal.yaml`, `comprehensive.yaml`, `soc2-focused.yaml`, `org-defaults.yaml`, and `repo-override.yaml`.

## SARIF output

Pipe stdout into `github/codeql-action/upload-sarif` to surface findings in GitHub Code Scanning. On private repos without GHAS, the upload will fail; the SARIF is still produced.

## Development

```
make check       # fmt, vet, lint, test (race detector)
make check-full  # above + govulncheck
```

`internal/collector` → `internal/policy` → `internal/report`. Design specs in [`docs/spec/`](docs/spec/); property tests pin the invariants defined there.

## License

[Apache 2.0](LICENSE) — Copyright 2026 Chainguard, Inc.
