# Contributing to ghcompliance

Thanks for your interest in improving ghcompliance.

## Development

Requires Go 1.25+ (the exact patch level is pinned in `go.mod`).

```bash
make build       # build ./bin/ghcompliance
make check       # fmt, vet, lint, test (race detector), nilaway
make check-full  # the above plus govulncheck
```

`make check` must pass before every commit. CI runs the same checks.

## Conventions

- **Run `make check` before each commit.** It runs gofmt, `go vet`,
  golangci-lint v2, nilaway, and the test suite with the race detector.
- **Add files explicitly** — never `git add -A`.
- **Pin GitHub Actions to a commit SHA** (with a trailing version comment),
  matching the existing workflows.
- **Keep `go.mod` pinned to a Go patch level.**
- **Update the specs in the same commit as the behavior they describe.** The
  load-bearing design docs live in [`docs/spec/`](docs/spec/); property tests
  pin the invariants stated there. When you change observable collector or
  evaluator behavior, update the relevant spec in the same change.
- Prefer table-driven tests and keep critical paths covered.

## Pull requests

- Keep the PR description accurate to the diff.
- Note any spec updates and new tests.
- Make sure `make check` is green.

## Reporting security issues

Please do not open public issues for security vulnerabilities. See
[SECURITY.md](SECURITY.md) for how to report them privately.

## Code of Conduct

This project follows our [Code of Conduct](CODE_OF_CONDUCT.md).
