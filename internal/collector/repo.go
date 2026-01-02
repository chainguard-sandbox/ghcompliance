package collector

import (
	"context"
	"fmt"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"

	"github.com/chainguard-sandbox/ghcompliance/internal/version"
)

const (
	statusEnabled = "enabled"
)

// CollectRepo collects repository-level controls.
// Uses try-pattern: gracefully handles permission denied (403/404).
// Missing permissions result in omitted fields (not errors).
func CollectRepo(ctx context.Context, client *github.Client, org, repo string, logger *clog.Logger) (*RepoControls, error) {
	startTime := time.Now()

	controls := &RepoControls{
		CollectedAt:  time.Now().UTC().Truncate(time.Second),
		Version:      version.Version,
		GitCommit:    version.GitCommit,
		Repository:   repo,
		Organization: org,
		CollectionMeta: &CollectionMetadata{
			ScanStatus: "complete",
			Warnings:   []CollectionWarning{},
		},
	}

	// Get base repo data
	repoData, resp, err := client.Repositories.Get(ctx, org, repo)
	if err != nil {
		if resp != nil && (resp.StatusCode == 403 || resp.StatusCode == 404) {
			logger.WarnContext(ctx, "insufficient permissions to access repo",
				"org", org,
				"repo", repo,
				"status", resp.StatusCode,
			)
			return controls, nil // Return empty controls
		}
		return nil, err
	}

	// Extract security settings from SecurityAndAnalysis
	extractSecuritySettings(controls, repoData)

	// Extract repository configuration
	extractRepoConfig(controls, repoData)

	// Check permissions to avoid unnecessary API calls
	hasAdmin := repoData.Permissions != nil && repoData.Permissions["admin"]

	// Collect additional security checks (requires API calls)
	collectSecurityFeatures(ctx, client, org, repo, repoData, controls)
	collectActionsSettings(ctx, client, org, repo, controls)
	collectAccessControls(ctx, client, org, repo, hasAdmin, controls)
	collectAlerts(ctx, client, org, repo, controls)

	// Finalize metadata
	controls.CollectionMeta.DurationMS = time.Since(startTime).Milliseconds()
	// TODO: Track fields_collected, fields_attempted, api_calls_made

	return controls, nil
}

// extractSecuritySettings extracts security settings from repository data.
func extractSecuritySettings(controls *RepoControls, repoData *github.Repository) {
	if repoData.SecurityAndAnalysis == nil {
		return
	}

	if repoData.SecurityAndAnalysis.SecretScanning != nil {
		enabled := repoData.SecurityAndAnalysis.SecretScanning.GetStatus() == statusEnabled
		controls.SecretScanning = &enabled
	}
	if repoData.SecurityAndAnalysis.SecretScanningPushProtection != nil {
		enabled := repoData.SecurityAndAnalysis.SecretScanningPushProtection.GetStatus() == statusEnabled
		controls.PushProtection = &enabled
	}
	if repoData.SecurityAndAnalysis.SecretScanningValidityChecks != nil {
		enabled := repoData.SecurityAndAnalysis.SecretScanningValidityChecks.GetStatus() == statusEnabled
		controls.SecretScanningValidityChecks = &enabled
	}
	if repoData.SecurityAndAnalysis.DependabotSecurityUpdates != nil {
		enabled := repoData.SecurityAndAnalysis.DependabotSecurityUpdates.GetStatus() == statusEnabled
		controls.DependabotAlertsEnabled = &enabled
	}
	if repoData.SecurityAndAnalysis.AdvancedSecurity != nil {
		enabled := repoData.SecurityAndAnalysis.AdvancedSecurity.GetStatus() == statusEnabled
		controls.AdvancedSecurity = &enabled
	}

	signoff := repoData.GetWebCommitSignoffRequired()
	controls.WebCommitSignoffRequired = &signoff
}

// extractRepoConfig extracts repository configuration.
func extractRepoConfig(controls *RepoControls, repoData *github.Repository) {
	controls.Private = repoData.GetPrivate()
	controls.Visibility = repoData.GetVisibility()
	controls.Archived = repoData.GetArchived()
	controls.Disabled = repoData.GetDisabled()
	controls.Fork = repoData.GetFork()
	controls.Template = repoData.GetIsTemplate()
	controls.DefaultBranch = repoData.GetDefaultBranch()
}

// collectSecurityFeatures collects additional security features.
func collectSecurityFeatures(ctx context.Context, client *github.Client, org, repo string, repoData *github.Repository, controls *RepoControls) {
	// Private vulnerability reporting (public repos only)
	if !repoData.GetPrivate() {
		if pvr, ok := tryCheckPrivateVulnerabilityReporting(ctx, client, org, repo, controls.CollectionMeta); ok {
			controls.PrivateVulnerabilityReporting = &pvr
		}
	}

	// Repository rulesets
	if rulesets, ok := tryCheckRulesets(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.Rulesets = rulesets
	}

	// Legacy branch protection (default branch only)
	if bp, ok := tryCheckBranchProtection(ctx, client, org, repo, repoData.GetDefaultBranch(), controls.CollectionMeta); ok {
		controls.BranchProtection = bp
	}

	// CODEOWNERS file
	if hasCodeowners, ok := tryCheckCodeowners(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.HasCodeowners = &hasCodeowners
	}
}

// collectActionsSettings collects GitHub Actions security settings.
func collectActionsSettings(ctx context.Context, client *github.Client, org, repo string, controls *RepoControls) {
	// Default workflow permissions
	if perms, ok := tryGetWorkflowPermissions(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.DefaultWorkflowPermissions = perms
	}

	// Actions permissions (which actions allowed)
	if actionsPerms, ok := tryGetActionsPermissions(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.ActionsPermissions = actionsPerms
	}

	// Fork PR workflow permissions
	if forkPerms, ok := tryGetForkPRWorkflowPermissions(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.ForkPRWorkflowPermissions = forkPerms
	}
}

// collectAccessControls collects access control settings.
func collectAccessControls(ctx context.Context, client *github.Client, org, repo string, hasAdmin bool, controls *RepoControls) {
	// Only collect if we have admin access
	if !hasAdmin {
		return
	}

	// Deploy keys
	if count, ok := tryCountDeployKeys(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.DeployKeysCount = &count
	}

	// Outside collaborators
	if count, ok := tryCountOutsideCollaborators(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.OutsideCollaboratorsCount = &count
	}

	// Direct collaborators
	if count, ok := tryCountDirectCollaborators(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.DirectCollaboratorsCount = &count
	}

	// Team permissions
	if teams, ok := tryListTeamPermissions(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.TeamPermissions = teams
	}
}

// collectAlerts collects security alert counts.
func collectAlerts(ctx context.Context, client *github.Client, org, repo string, controls *RepoControls) {
	// Secret scanning alerts
	if alerts, ok := tryCountSecretScanningAlerts(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.SecretScanningAlerts = alerts
	}

	// Dependabot alerts
	if alerts, ok := tryCountDependabotAlerts(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.DependabotAlerts = alerts
	}
}

// tryCheckPrivateVulnerabilityReporting checks if private vulnerability reporting is enabled.
func tryCheckPrivateVulnerabilityReporting(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (bool, bool) {
	// This endpoint is not in go-github yet, use raw request
	url := fmt.Sprintf("repos/%s/%s/private-vulnerability-reporting", org, repo)
	req, err := client.NewRequest("GET", url, nil)
	if err != nil {
		return false, false
	}

	var result struct {
		Enabled bool `json:"enabled"`
	}

	resp, err := client.Do(ctx, req, &result)
	if handleAPIError(resp, err, "private_vulnerability_reporting", meta) {
		return false, false
	}

	return result.Enabled, true
}

// tryCheckRulesets gets all rulesets that apply to the repository.
func tryCheckRulesets(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) ([]Ruleset, bool) {
	includesParents := false
	rulesets, resp, err := client.Repositories.GetAllRulesets(ctx, org, repo, &github.RepositoryListRulesetsOptions{
		IncludesParents: &includesParents,
	})
	if handleAPIError(resp, err, "rulesets", meta) {
		return nil, false
	}

	result := make([]Ruleset, 0, len(rulesets))
	for _, rs := range rulesets {
		result = append(result, Ruleset{
			Name:        rs.Name,
			Enforcement: string(rs.Enforcement),
			Source:      rs.Source,
		})
	}

	return result, true
}

// tryCheckBranchProtection checks legacy branch protection for the default branch.
func tryCheckBranchProtection(ctx context.Context, client *github.Client, org, repo, branch string, meta *CollectionMetadata) (*BranchProtection, bool) {
	protection, resp, err := client.Repositories.GetBranchProtection(ctx, org, repo, branch)
	if handleAPIError(resp, err, "branch_protection", meta) {
		return nil, false
	}

	if protection == nil {
		return nil, false
	}

	bp := &BranchProtection{}

	if protection.RequiredPullRequestReviews != nil {
		count := protection.RequiredPullRequestReviews.RequiredApprovingReviewCount
		bp.RequiredApprovingReviewCount = &count
		bp.DismissStaleReviews = &protection.RequiredPullRequestReviews.DismissStaleReviews
		bp.RequireCodeOwnerReviews = &protection.RequiredPullRequestReviews.RequireCodeOwnerReviews
	}

	if protection.EnforceAdmins != nil {
		enabled := protection.EnforceAdmins.Enabled
		bp.EnforceAdmins = &enabled
	}

	if protection.RequireLinearHistory != nil {
		enabled := protection.RequireLinearHistory.Enabled
		bp.RequireLinearHistory = &enabled
	}

	if protection.AllowForcePushes != nil {
		enabled := protection.AllowForcePushes.Enabled
		bp.AllowForcePushes = &enabled
	}

	if protection.AllowDeletions != nil {
		enabled := protection.AllowDeletions.Enabled
		bp.AllowDeletions = &enabled
	}

	if protection.RequiredStatusChecks != nil && protection.RequiredStatusChecks.Checks != nil {
		count := len(*protection.RequiredStatusChecks.Checks)
		if count > 0 {
			bp.RequiredStatusChecksCount = &count
		}
	}

	return bp, true
}

// tryCheckCodeowners checks if CODEOWNERS file exists.
//
//nolint:unparam // Second return (found) is always true by design (try-pattern)
func tryCheckCodeowners(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (bool, bool) {
	// Try standard locations: .github/CODEOWNERS, docs/CODEOWNERS, CODEOWNERS
	paths := []string{".github/CODEOWNERS", "docs/CODEOWNERS", "CODEOWNERS"}

	for _, path := range paths {
		_, _, resp, err := client.Repositories.GetContents(ctx, org, repo, path, nil)
		if err == nil {
			return true, true
		}
		// Only add warning for permission denied (403), not 404 (file not found)
		if resp != nil && resp.StatusCode == 403 {
			addWarning(meta, "PERMISSION_DENIED", "has_codeowners",
				"HTTP 403: insufficient permissions to check for CODEOWNERS")
			return false, false
		}
	}

	return false, true
}

// tryGetWorkflowPermissions gets default workflow permissions.
func tryGetWorkflowPermissions(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (*WorkflowPermissions, bool) {
	perms, resp, err := client.Repositories.GetDefaultWorkflowPermissions(ctx, org, repo)
	if handleAPIError(resp, err, "default_workflow_permissions", meta) {
		return nil, false
	}

	return &WorkflowPermissions{
		Permissions:                  perms.GetDefaultWorkflowPermissions(),
		CanApprovePullRequestReviews: perms.GetCanApprovePullRequestReviews(),
	}, true
}

// tryGetActionsPermissions gets Actions permissions.
func tryGetActionsPermissions(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (*ActionsPermissions, bool) {
	perms, resp, err := client.Repositories.GetActionsPermissions(ctx, org, repo)
	if handleAPIError(resp, err, "actions_permissions", meta) {
		return nil, false
	}

	if perms == nil {
		return nil, false
	}

	return &ActionsPermissions{
		Enabled:        perms.Enabled,
		AllowedActions: perms.AllowedActions,
	}, true
}

// tryGetForkPRWorkflowPermissions gets fork PR workflow permissions.
func tryGetForkPRWorkflowPermissions(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (*ForkPRWorkflowPermissions, bool) {
	perms, resp, err := client.Repositories.GetPrivateRepoForkPRWorkflowSettings(ctx, org, repo)
	if handleAPIError(resp, err, "fork_pr_workflow_permissions", meta) {
		return nil, false
	}

	if perms == nil {
		return nil, false
	}

	return &ForkPRWorkflowPermissions{
		RunWorkflowsFromForkPullRequests:  perms.RunWorkflowsFromForkPullRequests,
		SendWriteTokensToWorkflows:        perms.SendWriteTokensToWorkflows,
		SendSecretsAndVariables:           perms.SendSecretsAndVariables,
		RequireApprovalForForkPRWorkflows: perms.RequireApprovalForForkPRWorkflows,
	}, true
}

// tryCountDeployKeys counts deploy keys.
func tryCountDeployKeys(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (int, bool) {
	keys, resp, err := client.Repositories.ListKeys(ctx, org, repo, &github.ListOptions{PerPage: 100})
	if handleAPIError(resp, err, "deploy_keys_count", meta) {
		return 0, false
	}

	return len(keys), true
}

// tryCountOutsideCollaborators counts outside collaborators.
func tryCountOutsideCollaborators(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (int, bool) {
	collaborators, resp, err := client.Repositories.ListCollaborators(ctx, org, repo, &github.ListCollaboratorsOptions{
		Affiliation: "outside",
		ListOptions: github.ListOptions{PerPage: 100},
	})
	if handleAPIError(resp, err, "outside_collaborators_count", meta) {
		return 0, false
	}

	return len(collaborators), true
}

// tryCountDirectCollaborators counts direct collaborators (bypassing teams).
func tryCountDirectCollaborators(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (int, bool) {
	collaborators, resp, err := client.Repositories.ListCollaborators(ctx, org, repo, &github.ListCollaboratorsOptions{
		Affiliation: "direct",
		ListOptions: github.ListOptions{PerPage: 100},
	})
	if handleAPIError(resp, err, "direct_collaborators_count", meta) {
		return 0, false
	}

	return len(collaborators), true
}

// tryListTeamPermissions lists team permissions.
func tryListTeamPermissions(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) ([]TeamPermission, bool) {
	teams, resp, err := client.Repositories.ListTeams(ctx, org, repo, &github.ListOptions{PerPage: 100})
	if handleAPIError(resp, err, "team_permissions", meta) {
		return nil, false
	}

	result := make([]TeamPermission, 0, len(teams))
	for _, team := range teams {
		result = append(result, TeamPermission{
			Name:       team.GetName(),
			Permission: team.GetPermission(),
		})
	}

	return result, true
}

// tryCountSecretScanningAlerts counts open secret scanning alerts.
func tryCountSecretScanningAlerts(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (*AlertCount, bool) {
	alerts, resp, err := client.SecretScanning.ListAlertsForRepo(ctx, org, repo, &github.SecretScanningAlertListOptions{
		State:       "open",
		ListOptions: github.ListOptions{PerPage: 100},
	})
	if handleAPIError(resp, err, "secret_scanning_alerts", meta) {
		return nil, false
	}

	return &AlertCount{Open: len(alerts)}, true
}

// tryCountDependabotAlerts counts open Dependabot alerts with severity breakdown.
func tryCountDependabotAlerts(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (*DependabotAlertCount, bool) {
	alerts, resp, err := client.Dependabot.ListRepoAlerts(ctx, org, repo, &github.ListAlertsOptions{
		State: github.Ptr("open"),
	})
	if handleAPIError(resp, err, "dependabot_alerts", meta) {
		return nil, false
	}

	// Count by severity
	severity := &DependabotAlertSeverity{}
	critical, high, medium, low := 0, 0, 0, 0

	for _, alert := range alerts {
		if alert.SecurityAdvisory != nil && alert.SecurityAdvisory.Severity != nil {
			switch *alert.SecurityAdvisory.Severity {
			case "critical":
				critical++
			case "high":
				high++
			case "medium":
				medium++
			case "low":
				low++
			}
		}
	}

	if critical > 0 {
		severity.Critical = &critical
	}
	if high > 0 {
		severity.High = &high
	}
	if medium > 0 {
		severity.Medium = &medium
	}
	if low > 0 {
		severity.Low = &low
	}

	result := &DependabotAlertCount{
		Open: len(alerts),
	}

	if critical > 0 || high > 0 || medium > 0 || low > 0 {
		result.Severity = severity
	}

	return result, true
}
