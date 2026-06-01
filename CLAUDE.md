# Claude Development Guide

## Project Context

ghcompliance is a CLI tool for auditing and validating GitHub org/repo controls against policies. It uses go-github v80, generates SARIF reports, and syncs to GCS as the canonical store, with optional best-effort publication to GitHub Code Scanning.

## Reference Projects

- **chainguard-sandbox/go-linear**: Quality tooling, linters, CI/CD, and testing patterns. Mirror those conventions where applicable.

## Pre-Commit Rules

1. **Always run `make check` before every commit** (includes fmt, vet, lint, test)
2. **Never use `git add -A`** — always add specific files/directories explicitly

## Code Standards

- Use go-github v80 (latest)
- Try-pattern: `func try...() (*Type, bool)` where `false` = permission denied
- Structured logging with `slog`
- Table-driven and property-based tests; spec-driven invariants in `docs/spec/`
- 70%+ test coverage on critical paths
- No retry logic at the GitHub-client layer today. If a transient failure profile demands retries, add them with at least one real caller — a retry function with zero call sites is not a feature.
- Errors use plain `fmt.Errorf` wrapping with `%w`. The package historically exported a custom `ComplianceError` type and a retry surface; both were deleted as dead code (see `docs/spec/collector.md` §6).

## Quality Gates

- golangci-lint v2 (staticcheck, gosec, gocritic, errorlint, modernize, etc.)
- Race detector: `go test -race`
- Pin Go version to patch level in go.mod
- govulncheck for vulnerabilities

## Architecture Patterns

- Rate limiting: 25 API calls/repo, 1000-call buffer, 20 concurrent (see `pkg/github/ratelimit.go`)
- Error handling: continue with warnings, graceful degradation. Failed sub-collectors record `CollectionWarning` entries; the canonical `ScanStatus` enum reflects the outcome (`complete` / `partial` / `failed`).
- Findings publication: GCS is canonical (always written); GitHub Code Scanning is best-effort (skipped on GHAS-less private repos). See `docs/spec/collector.md` §5.1.
- Policy: org defaults (apply to all repos in an installation) + per-repo overrides; org-level findings anchor to `<org>/.github` when present.

## Specifications

The load-bearing artifacts for this codebase are the spec docs, not this file:

- `docs/spec/collector.md` — collector invariants, `ScanStatus`, findings publication contract
- `docs/spec/evaluator.md` — evaluator totality, `Outcome` semantics, severity preservation

Property tests in each package pin the §2 invariants. When changing observable behavior, update the spec in the same commit.
