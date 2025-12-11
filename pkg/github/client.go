package github

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"
)

// NewClient creates a new GitHub client with retry capabilities.
func NewClient(token string, logger *clog.Logger) *Client {
	if logger == nil {
		logger = clog.DefaultLogger()
	}

	httpClient := &http.Client{
		Timeout: 30 * time.Second,
	}

	ghClient := github.NewClient(httpClient).WithAuthToken(token)

	return &Client{
		Client:      ghClient,
		retryConfig: DefaultRetryConfig(),
		logger:      logger,
	}
}

// NewClientWithRetryConfig creates a new GitHub client with custom retry configuration.
func NewClientWithRetryConfig(token string, config RetryConfig, logger *clog.Logger) *Client {
	client := NewClient(token, logger)
	client.retryConfig = config
	return client
}

// DoWithRetry wraps a GitHub API call with retry logic.
// It automatically handles rate limiting, transient errors, and exponential backoff.
func (c *Client) DoWithRetry(ctx context.Context, fn func() (*github.Response, error)) (*github.Response, error) {
	var lastErr error
	var resp *github.Response

	for attempt := 0; attempt <= c.retryConfig.MaxRetries; attempt++ {
		if attempt > 0 {
			// Check if context is canceled before retrying
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
			}

			backoff := CalculateBackoff(attempt, c.retryConfig)

			c.logger.InfoContext(ctx, "retrying API call",
				"attempt", attempt,
				"max_retries", c.retryConfig.MaxRetries,
				"backoff", backoff,
			)

			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		// Execute the API call
		resp, lastErr = fn()

		// Success case
		if lastErr == nil && resp != nil && resp.StatusCode < 400 {
			return resp, nil
		}

		// Check if we should retry
		if !IsRetryable(resp, lastErr) {
			// Not retryable, return immediately
			return resp, lastErr
		}

		// Handle rate limiting with Retry-After header
		if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
			if retryAfter := ParseRetryAfter(resp.Header); retryAfter > 0 {
				c.logger.WarnContext(ctx, "rate limited, respecting Retry-After",
					"retry_after", retryAfter,
				)

				select {
				case <-time.After(retryAfter):
				case <-ctx.Done():
					return nil, ctx.Err()
				}

				// Retry immediately after waiting for Retry-After
				continue
			}
		}

		// Log the error
		if lastErr != nil {
			c.logger.WarnContext(ctx, "API call failed, will retry",
				"attempt", attempt,
				"error", lastErr,
			)
		} else if resp != nil {
			c.logger.WarnContext(ctx, "API call returned error status",
				"attempt", attempt,
				"status_code", resp.StatusCode,
			)
		}
	}

	// All retries exhausted
	if lastErr != nil {
		return resp, fmt.Errorf("max retries (%d) exceeded: %w", c.retryConfig.MaxRetries, lastErr)
	}

	if resp != nil {
		return resp, fmt.Errorf("max retries (%d) exceeded: last status code %d", c.retryConfig.MaxRetries, resp.StatusCode)
	}

	return nil, fmt.Errorf("max retries (%d) exceeded", c.retryConfig.MaxRetries)
}

// GetRateLimit returns the current rate limit status.
func (c *Client) GetRateLimit(ctx context.Context) (*github.RateLimits, error) {
	rate, resp, err := c.RateLimit.Get(ctx)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return nil, NewPermissionError("insufficient permissions to check rate limit", err)
		}
		return nil, fmt.Errorf("failed to get rate limit: %w", err)
	}
	return rate, nil
}

// CheckQuota verifies that sufficient API quota is available for the operation.
func (c *Client) CheckQuota(ctx context.Context, repoCount int) error {
	return CheckRateLimit(ctx, c.Client, repoCount, c.logger)
}
