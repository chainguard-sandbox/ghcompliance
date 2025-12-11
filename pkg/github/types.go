package github

import (
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"
)

// Client wraps the go-github client with retry logic and observability.
type Client struct {
	*github.Client
	retryConfig RetryConfig
	logger      *clog.Logger
}

// RetryConfig controls retry behavior.
type RetryConfig struct {
	MaxRetries     int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	BackoffFactor  float64
	JitterFraction float64
}
