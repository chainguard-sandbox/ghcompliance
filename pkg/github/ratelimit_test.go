package github

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"
)

// newRateLimitClient returns a go-github client whose /rate_limit endpoint
// reports the given remaining core quota.
func newRateLimitClient(t *testing.T, remaining int) *github.Client {
	t.Helper()
	reset := time.Now().Add(time.Hour).Unix()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"resources":{"core":{"limit":5000,"remaining":%d,"reset":%d}}}`, remaining, reset)
	}))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL + "/")
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	c := github.NewClient(nil)
	c.BaseURL = u
	return c
}

// TestCheckRateLimit pins the quota math, including the ~160-repos-per-5k
// claim documented in the README. requiredCalls = OrgOverheadCalls +
// repoCount*MaxAPICallsPerRepo; the check fails when
// remaining < requiredCalls + RateLimitBuffer.
func TestCheckRateLimit(t *testing.T) {
	t.Parallel()
	logger := clog.New(slog.NewTextHandler(io.Discard, nil))

	tests := []struct {
		name      string
		remaining int
		repoCount int
		wantErr   bool
	}{
		// 1 repo needs 7 + 25 + 1000 = 1032.
		{"exactly enough for one repo", 1032, 1, false},
		{"one short for one repo", 1031, 1, true},
		// 159 repos: 7 + 3975 + 1000 = 4982 <= 5000 (fits).
		{"159 repos fit in 5000", 5000, 159, false},
		// 160 repos: 7 + 4000 + 1000 = 5007 > 5000 (refused).
		{"160 repos exceed 5000", 5000, 160, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client := newRateLimitClient(t, tc.remaining)
			err := CheckRateLimit(context.Background(), client, tc.repoCount, logger)
			if (err != nil) != tc.wantErr {
				t.Errorf("CheckRateLimit(remaining=%d, repos=%d) err=%v, wantErr=%v",
					tc.remaining, tc.repoCount, err, tc.wantErr)
			}
		})
	}
}
