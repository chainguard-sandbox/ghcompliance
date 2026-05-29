package github

import (
	"context"
	"fmt"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"
)

const (
	// OrgOverheadCalls is the estimated number of API calls for org-level data.
	// Based on ghcheck production data: org settings, security managers, webhooks, etc.
	OrgOverheadCalls = 7

	// MaxAPICallsPerRepo is the per-repo API call budget used by CheckRateLimit.
	// Baseline (measured in TestCollectRepo_APICallCount): 19 calls for a public
	// repo with full admin access, zero rulesets, single page on all list
	// endpoints, sensitive=false. Private repos make 18 (no PVR endpoint).
	// Each ruleset adds 1 call (detail fetch). Paginating list endpoints
	// (collaborators, teams, alert counts) add 1 call per extra page.
	// 25 provides headroom for a typical repo with 1-3 rulesets and some pagination.
	MaxAPICallsPerRepo = 25

	// RateLimitBuffer is the safety margin to reserve.
	// Leaves headroom for org-level API calls and pagination overhead.
	// Based on ghcheck production experience: 1000 buffer allows ~160 repos/batch.
	RateLimitBuffer = 1000

	// RateLimitWarning is the threshold for warning logs.
	RateLimitWarning = 100

	// DefaultConcurrency is the default number of concurrent repo operations.
	// Set to 20 to balance performance with API rate limiting.
	DefaultConcurrency = 20
)

// CheckRateLimit verifies sufficient API quota is available.
// Returns an error if the remaining quota is insufficient for the planned operations.
func CheckRateLimit(ctx context.Context, client *github.Client, repoCount int, logger *clog.Logger) error {
	rate, _, err := client.RateLimit.Get(ctx)
	if err != nil {
		return fmt.Errorf("failed to get rate limit: %w", err)
	}

	core := rate.Core
	remaining := core.Remaining
	resetTime := core.Reset.Time

	logger.InfoContext(ctx, "rate limit check",
		"remaining", remaining,
		"limit", core.Limit,
		"reset", resetTime.Format(time.RFC3339),
	)

	// Calculate required calls
	requiredCalls := OrgOverheadCalls + (repoCount * MaxAPICallsPerRepo)

	// Check if we have enough quota
	if remaining < requiredCalls+RateLimitBuffer {
		return fmt.Errorf(
			"insufficient API quota: need %d calls (%d repos * %d + %d org overhead + %d buffer), have %d remaining (resets at %s)",
			requiredCalls+RateLimitBuffer,
			repoCount,
			MaxAPICallsPerRepo,
			OrgOverheadCalls,
			RateLimitBuffer,
			remaining,
			resetTime.Format(time.RFC3339),
		)
	}

	// Warn if approaching limit
	if remaining < RateLimitWarning {
		logger.WarnContext(ctx, "approaching rate limit",
			"remaining", remaining,
			"threshold", RateLimitWarning,
		)
	}

	return nil
}
