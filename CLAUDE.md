# Claude Development Guide

## Project Context

ghcompliance is a GitHub App for auditing and validating GitHub org/repo controls against policies. It uses go-github v80, generates SARIF reports, and syncs to GCS.

## Reference Projects

- **ghcheck** (`~/code/chainguard-dev/prodsec/tools/ghcheck`): Control collection patterns, try-pattern for permissions
- **go-linear** (`~/code/eslerm/go-linear`): Quality tooling, linters, CI/CD, testing patterns
- **chainguard-dev/mono** & **chainguard-dev/infra**: GCS authentication patterns, Workload Identity

## Pre-Commit Rules

1. **Always run `make check` before every commit** (includes fmt, vet, lint, test)
2. **Never use `git add -A`** - Always add specific files/directories explicitly

## Code Standards

- Use go-github v80 (latest)
- Custom error types with `Unwrap()` for error chains
- Try-pattern: `func try...() (*Type, bool)` where false = permission denied
- Structured logging with `slog`
- Table-driven tests
- 70%+ test coverage on critical paths
- Exponential backoff + jitter for retries

## Quality Gates

- golangci-lint v2 (staticcheck, gosec, gocritic, errorlint, etc.)
- Race detector: `go test -race`
- Pin Go version to patch level in go.mod
- govulncheck for vulnerabilities

## Architecture Patterns

- Rate limiting: ~25 API calls/repo, 500 buffer, 20 concurrent
- Error handling: Continue with warnings, graceful degradation
- GCS auth: Workload Identity (no service account keys)
- Policy: Org defaults (.github) + repo overrides (individual repos)

## Implementation Plan

See `.claude/plans/piped-painting-cherny.md` for complete architecture and sequencing.
