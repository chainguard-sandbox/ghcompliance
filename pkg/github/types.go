// Package github wraps the go-github client with a thin layer for
// observability (logging) and rate-limit budgeting.
//
// The package historically also exported a retry framework and a
// custom error type; both were dead surface (no real callers) and
// were removed. See docs/spec/collector.md §6 for the invariants and
// the rationale.
package github

import (
	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"
)

// Client wraps the go-github client with observability.
//
// This package historically exported a retry surface — RetryConfig,
// DoWithRetry, CalculateBackoff, IsRetryable, ParseRetryAfter — that no
// caller ever invoked. The symbols were deleted (invariant I6 in
// docs/spec/collector.md): a function the binary never executes is not
// a feature, it is a lie about behavior. If retry logic is needed, it
// should be added with at least one real caller from day one.
type Client struct {
	*github.Client
	logger *clog.Logger
}
