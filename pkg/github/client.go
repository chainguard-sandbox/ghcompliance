package github

import (
	"context"
	"net/http"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"
)

// NewClient creates a new GitHub client.
//
// Historically this function initialized a retry configuration that was
// never consulted by any call site, and the package exported a
// ComplianceError type with five constructors of which only one had a
// caller. Both have been removed (invariant I6 and its follow-up): if
// retries become necessary, add them with at least one real caller;
// the package now uses plain wrapped errors from fmt.Errorf.
func NewClient(token string, logger *clog.Logger) *Client {
	if logger == nil {
		logger = clog.DefaultLogger()
	}

	httpClient := &http.Client{
		Timeout: 30 * time.Second,
	}

	ghClient := github.NewClient(httpClient).WithAuthToken(token)

	return &Client{
		Client: ghClient,
		logger: logger,
	}
}

// CheckQuota verifies that sufficient API quota is available for the operation.
func (c *Client) CheckQuota(ctx context.Context, repoCount int) error {
	return CheckRateLimit(ctx, c.Client, repoCount, c.logger)
}
