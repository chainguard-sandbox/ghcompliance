package collector

import (
	"context"
	"sync"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"
	"golang.org/x/sync/errgroup"

	"github.com/chainguard-sandbox/ghcompliance/internal/version"
	ghclient "github.com/chainguard-sandbox/ghcompliance/pkg/github"
)

// OrgScan represents a complete organization scan (org + all repos).
// Follows ghcheck structure: one file per moment in time.
type OrgScan struct {
	// Metadata
	CollectedAt  time.Time `json:"collected_at"`
	Version      string    `json:"version"`
	GitCommit    string    `json:"git_commit"`
	Organization string    `json:"organization"`

	// Org-level settings
	OrgSettings *OrgControls `json:"org_settings"`

	// All repositories (map: repo name → controls)
	Repositories map[string]*RepoControls `json:"repositories"`
}

// ScanOrg performs a complete organization scan (org + all repos).
// Returns one atomic snapshot with org settings and all repository controls.
func ScanOrg(ctx context.Context, client *ghclient.Client, org string, logger *clog.Logger) (*OrgScan, error) {
	startTime := time.Now()

	scan := &OrgScan{
		CollectedAt:  time.Now().UTC().Truncate(time.Second),
		Version:      version.Version,
		GitCommit:    version.GitCommit,
		Organization: org,
		Repositories: make(map[string]*RepoControls),
	}

	// Collect org-level settings
	logger.InfoContext(ctx, "collecting org settings", "org", org)
	orgControls, err := CollectOrg(ctx, client.Client, org, logger)
	if err != nil {
		return nil, err
	}
	scan.OrgSettings = orgControls

	// List all repositories
	logger.InfoContext(ctx, "listing repositories", "org", org)
	opts := &github.RepositoryListByOrgOptions{
		ListOptions: github.ListOptions{PerPage: 100},
	}

	var allRepos []*github.Repository
	for {
		repos, resp, err := client.Repositories.ListByOrg(ctx, org, opts)
		if err != nil {
			return nil, err
		}
		allRepos = append(allRepos, repos...)

		if resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}

	logger.InfoContext(ctx, "found repositories", "count", len(allRepos))

	// Check rate limit before scanning repos
	if err := client.CheckQuota(ctx, len(allRepos)); err != nil {
		return nil, err
	}

	// Collect repository controls concurrently
	logger.InfoContext(ctx, "collecting repository controls", "count", len(allRepos))

	sem := make(chan struct{}, ghclient.DefaultConcurrency)
	mu := sync.Mutex{}
	g, ctx := errgroup.WithContext(ctx)

	for _, repo := range allRepos {
		repoName := repo.GetName()

		sem <- struct{}{} // acquire

		g.Go(func() error {
			defer func() { <-sem }() // release

			controls, err := CollectRepo(ctx, client.Client, org, repoName, logger)
			if err != nil {
				logger.WarnContext(ctx, "failed to collect repo controls",
					"org", org,
					"repo", repoName,
					"error", err,
				)
				// Continue with partial data
				return nil
			}

			mu.Lock()
			scan.Repositories[repoName] = controls
			mu.Unlock()

			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	duration := time.Since(startTime)
	logger.InfoContext(ctx, "scan complete",
		"org", org,
		"org_fields", len(orgControls.SecurityManagerTeams)+10, // approximate
		"repo_count", len(scan.Repositories),
		"duration_ms", duration.Milliseconds(),
	)

	return scan, nil
}
