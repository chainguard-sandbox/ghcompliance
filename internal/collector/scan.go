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
//
// There is NO single "collected at" instant — the scan is a union of
// point-observations over a duration. The type makes this explicit by
// exposing two timestamps:
//
//   - ScanStartedAt: when ScanOrg began. Use this as a stable scan
//     identifier (e.g. for archival object names).
//   - ScanCompletedAt: when ScanOrg finished. The difference is the
//     spread over which entity timestamps fall.
//
// Each `OrgControls.CollectedAt` and `RepoControls.CollectedAt` carries
// its own observation time and lies somewhere in the closed interval
// [ScanStartedAt, ScanCompletedAt]. Operators reasoning about
// correlated change must consult the per-entity timestamps; the
// top-level pair only bounds them.
//
// See docs/spec/collector.md §6 (I9 resolution) for the rationale.
// The type does not pretend to be an atomic snapshot.
type OrgScan struct {
	// Metadata
	ScanStartedAt   time.Time `json:"scan_started_at"`
	ScanCompletedAt time.Time `json:"scan_completed_at"`
	Version         string    `json:"version"`
	GitCommit       string    `json:"git_commit"`
	Organization    string    `json:"organization"`

	// Org-level settings
	OrgSettings *OrgControls `json:"org_settings"`

	// All repositories (map: repo name → controls)
	Repositories map[string]*RepoControls `json:"repositories"`
}

// statusSeverity orders ScanStatus from least to most severe so the worst
// outcome can be selected. Empty/unknown sorts as complete (0).
func statusSeverity(s ScanStatus) int {
	switch s {
	case ScanStatusFailed:
		return 2
	case ScanStatusPartial:
		return 1
	default: // ScanStatusComplete or empty
		return 0
	}
}

// WorstStatus returns the most severe ScanStatus among the inputs, ordered
// failed > partial > complete. With no inputs it returns ScanStatusComplete.
func WorstStatus(statuses ...ScanStatus) ScanStatus {
	worst := ScanStatusComplete
	for _, s := range statuses {
		if statusSeverity(s) > statusSeverity(worst) {
			worst = s
		}
	}
	return worst
}

// OrgScanStatus returns the worst ScanStatus across an OrgScan's org settings
// and every repository. A nil CollectionMeta is treated as complete.
func OrgScanStatus(scan *OrgScan) ScanStatus {
	var statuses []ScanStatus
	if scan.OrgSettings != nil && scan.OrgSettings.CollectionMeta != nil {
		statuses = append(statuses, scan.OrgSettings.CollectionMeta.ScanStatus)
	}
	for _, rc := range scan.Repositories {
		if rc != nil && rc.CollectionMeta != nil {
			statuses = append(statuses, rc.CollectionMeta.ScanStatus)
		}
	}
	return WorstStatus(statuses...)
}

// ScanOrg performs a complete organization scan (org + all repos).
// The returned OrgScan is a union of point-observations, not an atomic
// snapshot — see OrgScan's docstring and docs/spec/collector.md §6 (I9).
func ScanOrg(ctx context.Context, client *ghclient.Client, org string, logger *clog.Logger, copts CollectorOptions) (*OrgScan, error) {
	startTime := time.Now()

	scan := &OrgScan{
		ScanStartedAt: time.Now().UTC().Truncate(time.Second),
		Version:       version.Version,
		GitCommit:     version.GitCommit,
		Organization:  org,
		Repositories:  make(map[string]*RepoControls),
	}

	// Collect org-level settings
	logger.InfoContext(ctx, "collecting org settings", "org", org)
	orgControls, err := CollectOrg(ctx, client.Client, org, logger, copts)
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

			controls, err := CollectRepo(ctx, client.Client, org, repoName, logger, copts)
			if controls != nil && controls.CollectionMeta != nil &&
				controls.CollectionMeta.APICallsCount > ghclient.MaxAPICallsPerRepo {
				logger.WarnContext(ctx, "repo exceeded API call budget",
					"repo", repoName,
					"api_calls", controls.CollectionMeta.APICallsCount,
					"budget", ghclient.MaxAPICallsPerRepo,
				)
			}
			if err != nil {
				logger.WarnContext(ctx, "failed to collect repo controls",
					"org", org,
					"repo", repoName,
					"error", err,
				)
				// Per docs/spec/collector.md §3.3 (I14): a failed repo must
				// appear in OrgScan.Repositories with ScanStatus=failed, so
				// absence-from-map can only mean absence-from-org. When the
				// underlying CollectRepo returns nil controls (transient
				// network/5xx — see I15), synthesize a marker record here
				// so the operator's inventory file always tells the truth.
				if controls == nil {
					controls = &RepoControls{
						Organization: org,
						Repository:   repoName,
						CollectedAt:  time.Now().UTC().Truncate(time.Second),
						CollectionMeta: &CollectionMetadata{
							Warnings: []CollectionWarning{{
								Code:    "API_ERROR",
								Field:   "repository",
								Message: err.Error(),
							}},
						},
					}
					finalizeScanStatus(controls.CollectionMeta, true)
				}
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

	scan.ScanCompletedAt = time.Now().UTC().Truncate(time.Second)
	duration := time.Since(startTime)
	logger.InfoContext(ctx, "scan complete",
		"org", org,
		"org_fields", len(orgControls.SecurityManagerTeams)+10, // approximate
		"repo_count", len(scan.Repositories),
		"duration_ms", duration.Milliseconds(),
		"spread_seconds", scan.ScanCompletedAt.Sub(scan.ScanStartedAt).Seconds(),
	)

	return scan, nil
}
