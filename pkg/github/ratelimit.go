package github

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"
)

const (
	// OrgOverheadCalls is the estimated number of API calls for org-level data.
	// Based on ghcheck production data: org settings, security managers, webhooks, etc.
	OrgOverheadCalls = 7

	// MaxAPICallsPerRepo is the worst-case API calls per repository.
	// Conservative estimate: base 18-20 calls + ~5 environments.
	// Based on ghcheck production measurements with full admin access.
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

// DefaultRetryConfig returns the default retry configuration.
func DefaultRetryConfig() RetryConfig {
	return RetryConfig{
		MaxRetries:     3,
		InitialBackoff: 1 * time.Second,
		MaxBackoff:     30 * time.Second,
		BackoffFactor:  2.0,
		JitterFraction: 0.1,
	}
}

// CalculateBackoff calculates the backoff duration for a given attempt.
// It applies exponential backoff with jitter to avoid thundering herd.
func CalculateBackoff(attempt int, config RetryConfig) time.Duration {
	if attempt <= 0 {
		return 0
	}

	// Exponential backoff: initial * (factor ^ (attempt - 1))
	initialBackoff := float64(config.InitialBackoff) * math.Pow(config.BackoffFactor, float64(attempt-1))
	maxBackoff := float64(config.MaxBackoff)
	backoff := min(initialBackoff, maxBackoff)

	// Add jitter: ±10% random variation
	jitterValue := rand.Float64() //nolint:gosec // G404: math/rand is fine for jitter (not security-critical)
	jitter := backoff * config.JitterFraction * (jitterValue*2 - 1)

	return time.Duration(backoff + jitter)
}

// ParseRetryAfter extracts the Retry-After header value.
// Returns 0 if the header is not present or invalid.
func ParseRetryAfter(header http.Header) time.Duration {
	retryAfter := header.Get("Retry-After")
	if retryAfter == "" {
		return 0
	}

	// Try parsing as seconds
	if seconds, err := strconv.ParseInt(retryAfter, 10, 64); err == nil {
		return time.Duration(seconds) * time.Second
	}

	// Try parsing as HTTP date
	if t, err := time.Parse(time.RFC1123, retryAfter); err == nil {
		duration := time.Until(t)
		if duration > 0 {
			return duration
		}
	}

	return 0
}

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

// IsRetryable determines if an error should be retried.
func IsRetryable(resp *github.Response, err error) bool {
	if err != nil {
		// Check if it's a context error (timeout, cancellation)
		if ctx := context.Background(); ctx.Err() != nil {
			return false // Don't retry context errors
		}
		// Network errors are retryable
		return true
	}

	if resp != nil {
		// Retry on rate limit (429)
		if resp.StatusCode == http.StatusTooManyRequests {
			return true
		}
		// Retry on server errors (500-599)
		if resp.StatusCode >= 500 && resp.StatusCode < 600 {
			return true
		}
	}

	return false
}
