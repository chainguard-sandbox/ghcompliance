package collector

import (
	"cmp"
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
// Set opts.Sensitive to collect identity-level PII (collaborator lists,
// invitation emails); without it only counts are collected.
func CollectRepo(ctx context.Context, client *github.Client, org, repo string, logger *clog.Logger, opts CollectorOptions) (*RepoControls, error) {
	startTime := time.Now()

	// Wrap the client with a per-repo call counter; all try* helpers use this.
	client, apiCounter := newCountingClient(client)

	controls := &RepoControls{
		CollectedAt:  time.Now().UTC().Truncate(time.Second),
		Version:      version.Version,
		GitCommit:    version.GitCommit,
		Repository:   repo,
		Organization: org,
		CollectionMeta: &CollectionMetadata{
			// ScanStatus is finalized at function exit by finalizeScanStatus;
			// keep the slice initialized so JSON marshals consistently.
			Warnings: []CollectionWarning{},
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
			addWarning(controls.CollectionMeta, "PERMISSION_DENIED", "repository",
				fmt.Sprintf("HTTP %d on Repositories.Get: %v", resp.StatusCode, err))
			finalizeScanStatus(controls.CollectionMeta, true)
			controls.CollectionMeta.APICallsCount = apiCounter.count
			controls.CollectionMeta.DurationMS = time.Since(startTime).Milliseconds()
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
	collectAccessControls(ctx, client, org, repo, hasAdmin, opts.Sensitive, controls)
	collectAlerts(ctx, client, org, repo, controls)

	// Finalize metadata
	controls.CollectionMeta.APICallsCount = apiCounter.count
	controls.CollectionMeta.DurationMS = time.Since(startTime).Milliseconds()
	finalizeScanStatus(controls.CollectionMeta, false)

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
		if pvr, ok := tryCheckRepoPrivateVulnerabilityReporting(ctx, client, org, repo, controls.CollectionMeta); ok {
			controls.PrivateVulnerabilityReporting = &pvr
		}
	}

	// Code security configuration
	if configName, ok := tryGetRepoCodeSecurityConfiguration(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.CodeSecurityConfiguration = &configName
	}

	// Repository rulesets
	if rulesets, ok := tryListRepoRulesets(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.Rulesets = rulesets
	}

	// Legacy branch protection (default branch only)
	if bp, ok := tryGetRepoBranchProtection(ctx, client, org, repo, repoData.GetDefaultBranch(), controls.CollectionMeta); ok {
		controls.BranchProtection = bp
	}

	// CODEOWNERS file
	if hasCodeowners, ok := tryCheckRepoCodeowners(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.HasCodeowners = &hasCodeowners
	}

	// Deployment environments
	if environments, ok := tryListRepoEnvironments(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.Environments = environments
	}
}

// collectActionsSettings collects GitHub Actions security settings.
func collectActionsSettings(ctx context.Context, client *github.Client, org, repo string, controls *RepoControls) {
	// Default workflow permissions
	if perms, ok := tryGetRepoWorkflowPermissions(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.DefaultWorkflowPermissions = perms
	}

	// Actions permissions (which actions allowed)
	if actionsPerms, ok := tryGetRepoActionsPermissions(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.ActionsPermissions = actionsPerms
	}

	// Fork PR workflow permissions
	if forkPerms, ok := tryGetRepoForkPRWorkflowPermissions(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.ForkPRWorkflowPermissions = forkPerms
	}
}

// collectAccessControls collects access control settings.
// sensitive gates collection of identity-level PII (collaborator lists, invitation emails).
func collectAccessControls(ctx context.Context, client *github.Client, org, repo string, hasAdmin, sensitive bool, controls *RepoControls) {
	// Only collect if we have admin access
	if !hasAdmin {
		return
	}

	// Deploy keys count - always collected (aggregate, no PII)
	if count, ok := tryCountRepoDeployKeys(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.DeployKeysCount = &count
	}

	// Outside collaborators count - always collected (aggregate, no PII)
	if count, ok := tryCountRepoOutsideCollaborators(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.OutsideCollaboratorsCount = &count
	}

	// Outside collaborators list (includes login, permission — PII)
	if sensitive {
		if collaborators, ok := tryListRepoOutsideCollaborators(ctx, client, org, repo, controls.CollectionMeta); ok {
			controls.OutsideCollaborators = collaborators
		}
	}

	// Pending invitations (includes email addresses — PII)
	if sensitive {
		if invitations, ok := tryListRepoPendingInvitations(ctx, client, org, repo, controls.CollectionMeta); ok {
			controls.PendingInvitations = invitations
		}
	}

	// Direct collaborators count - always collected (aggregate, no PII)
	if count, ok := tryCountRepoDirectCollaborators(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.DirectCollaboratorsCount = &count
	}

	// Team permissions - always collected (team names, not individuals)
	if teams, ok := tryListRepoTeamPermissions(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.TeamPermissions = teams
	}
}

// collectAlerts collects security alert counts.
func collectAlerts(ctx context.Context, client *github.Client, org, repo string, controls *RepoControls) {
	// Secret scanning alerts
	if alerts, ok := tryCountRepoSecretScanningAlerts(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.SecretScanningAlerts = alerts
	}

	// Dependabot alerts
	if alerts, ok := tryCountRepoDependabotAlerts(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.DependabotAlerts = alerts
	}

	// Code scanning alerts
	if alerts, ok := tryCountRepoCodeScanningAlerts(ctx, client, org, repo, controls.CollectionMeta); ok {
		controls.CodeScanningAlerts = alerts
	}
}

// tryCheckRepoPrivateVulnerabilityReporting checks if private vulnerability reporting is enabled.
func tryCheckRepoPrivateVulnerabilityReporting(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (bool, bool) {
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
	if handleAPIError(resp, err, "repo_private_vulnerability_reporting", meta) {
		return false, false
	}

	return result.Enabled, true
}

// tryGetRepoCodeSecurityConfiguration gets the code security configuration applied to the repository.
func tryGetRepoCodeSecurityConfiguration(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (string, bool) {
	cfg, resp, err := client.Organizations.GetCodeSecurityConfigurationForRepository(ctx, org, repo)
	if handleAPIError(resp, err, "repo_code_security_configuration", meta) {
		return "", false
	}

	if cfg == nil || cfg.Configuration == nil {
		return "", false
	}

	return cfg.Configuration.Name, true
}

// tryListRepoRulesets lists all rulesets that apply to the repository with detailed rules.
func tryListRepoRulesets(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) ([]Ruleset, bool) {
	var result []Ruleset
	includesParents := false
	opts := &github.RepositoryListRulesetsOptions{
		IncludesParents: &includesParents,
		ListOptions:     github.ListOptions{PerPage: 100},
	}

	for {
		rulesets, resp, err := client.Repositories.GetAllRulesets(ctx, org, repo, opts)
		if handleAPIError(resp, err, "repo_rulesets", meta) {
			return nil, false
		}

		for _, rulesetSummary := range rulesets {
			// Fetch full ruleset details to get rules
			fullRuleset, resp, err := client.Repositories.GetRuleset(ctx, org, repo, rulesetSummary.GetID(), false)
			if handleAPIError(resp, err, "repo_ruleset_details", meta) || fullRuleset == nil {
				// If we can't get details, include summary only
				result = append(result, Ruleset{
					ID:          rulesetSummary.GetID(),
					Name:        rulesetSummary.Name,
					Enforcement: string(rulesetSummary.Enforcement),
					Target:      getTarget(rulesetSummary.Target),
					Source:      rulesetSummary.Source,
				})
				continue
			}

			// Extract detailed ruleset information
			ruleset := extractRulesetDetails(fullRuleset, rulesetSummary.Source)
			result = append(result, ruleset)
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return result, true
}

// tryGetRepoBranchProtection gets legacy branch protection for the default branch.
func tryGetRepoBranchProtection(ctx context.Context, client *github.Client, org, repo, branch string, meta *CollectionMetadata) (*BranchProtection, bool) {
	protection, resp, err := client.Repositories.GetBranchProtection(ctx, org, repo, branch)
	if handleAPIError(resp, err, "repo_branch_protection", meta) {
		return nil, false
	}

	if protection == nil {
		return nil, false
	}

	result := &BranchProtection{}

	if protection.RequiredPullRequestReviews != nil {
		count := protection.RequiredPullRequestReviews.RequiredApprovingReviewCount
		result.RequiredApprovingReviewCount = &count
		result.DismissStaleReviews = &protection.RequiredPullRequestReviews.DismissStaleReviews
		result.RequireCodeOwnerReviews = &protection.RequiredPullRequestReviews.RequireCodeOwnerReviews
	}

	if protection.EnforceAdmins != nil {
		enabled := protection.EnforceAdmins.Enabled
		result.EnforceAdmins = &enabled
	}

	if protection.RequireLinearHistory != nil {
		enabled := protection.RequireLinearHistory.Enabled
		result.RequireLinearHistory = &enabled
	}

	if protection.AllowForcePushes != nil {
		enabled := protection.AllowForcePushes.Enabled
		result.AllowForcePushes = &enabled
	}

	if protection.AllowDeletions != nil {
		enabled := protection.AllowDeletions.Enabled
		result.AllowDeletions = &enabled
	}

	if protection.RequiredStatusChecks != nil && protection.RequiredStatusChecks.Checks != nil {
		count := len(*protection.RequiredStatusChecks.Checks)
		if count > 0 {
			result.RequiredStatusChecksCount = &count
		}
	}

	return result, true
}

// tryCheckRepoCodeowners checks if CODEOWNERS file exists.
//
//nolint:unparam // Second return (found) is always true by design (try-pattern)
func tryCheckRepoCodeowners(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (bool, bool) {
	// Try standard locations: .github/CODEOWNERS, docs/CODEOWNERS, CODEOWNERS
	paths := []string{".github/CODEOWNERS", "docs/CODEOWNERS", "CODEOWNERS"}

	for _, path := range paths {
		_, _, resp, err := client.Repositories.GetContents(ctx, org, repo, path, nil)
		if err == nil {
			return true, true
		}
		// Only add warning for permission denied (403), not 404 (file not found)
		if resp != nil && resp.StatusCode == 403 {
			addWarning(meta, "PERMISSION_DENIED", "repo_has_codeowners",
				"HTTP 403: insufficient permissions to check for CODEOWNERS")
			return false, false
		}
	}

	return false, true
}

// tryGetRepoWorkflowPermissions gets default workflow permissions.
func tryGetRepoWorkflowPermissions(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (*WorkflowPermissions, bool) {
	perms, resp, err := client.Repositories.GetDefaultWorkflowPermissions(ctx, org, repo)
	if handleAPIError(resp, err, "repo_default_workflow_permissions", meta) {
		return nil, false
	}

	return &WorkflowPermissions{
		Permissions:                  perms.GetDefaultWorkflowPermissions(),
		CanApprovePullRequestReviews: perms.GetCanApprovePullRequestReviews(),
	}, true
}

// tryGetRepoActionsPermissions gets Actions permissions.
func tryGetRepoActionsPermissions(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (*ActionsPermissions, bool) {
	perms, resp, err := client.Repositories.GetActionsPermissions(ctx, org, repo)
	if handleAPIError(resp, err, "repo_actions_permissions", meta) {
		return nil, false
	}

	if perms == nil {
		return nil, false
	}

	return &ActionsPermissions{
		Enabled:            perms.Enabled,
		AllowedActions:     perms.AllowedActions,
		SHAPinningRequired: perms.SHAPinningRequired,
	}, true
}

// tryGetRepoForkPRWorkflowPermissions gets fork PR workflow permissions.
func tryGetRepoForkPRWorkflowPermissions(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (*ForkPRWorkflowPermissions, bool) {
	perms, resp, err := client.Repositories.GetPrivateRepoForkPRWorkflowSettings(ctx, org, repo)
	if handleAPIError(resp, err, "repo_fork_pr_workflow_permissions", meta) {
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

// tryCountRepoDeployKeys counts deploy keys.
func tryCountRepoDeployKeys(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (int, bool) {
	var count int
	opts := &github.ListOptions{PerPage: 100}

	for {
		keys, resp, err := client.Repositories.ListKeys(ctx, org, repo, opts)
		if handleAPIError(resp, err, "repo_deploy_keys_count", meta) {
			return 0, false
		}
		count += len(keys)

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return count, true
}

// tryCountRepoOutsideCollaborators counts outside collaborators.
func tryCountRepoOutsideCollaborators(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (int, bool) {
	var count int
	opts := &github.ListCollaboratorsOptions{
		Affiliation: "outside",
		ListOptions: github.ListOptions{PerPage: 100},
	}

	for {
		collaborators, resp, err := client.Repositories.ListCollaborators(ctx, org, repo, opts)
		if handleAPIError(resp, err, "repo_outside_collaborators_count", meta) {
			return 0, false
		}
		count += len(collaborators)

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return count, true
}

// tryListRepoOutsideCollaborators lists outside collaborators with details.
func tryListRepoOutsideCollaborators(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) ([]ExternalCollaborator, bool) {
	var result []ExternalCollaborator
	opts := &github.ListCollaboratorsOptions{
		Affiliation: "outside",
		ListOptions: github.ListOptions{PerPage: 100},
	}

	for {
		collaborators, resp, err := client.Repositories.ListCollaborators(ctx, org, repo, opts)
		if handleAPIError(resp, err, "repo_outside_collaborators", meta) {
			return nil, false
		}

		for _, c := range collaborators {
			collaborator := ExternalCollaborator{
				Login:      c.GetLogin(),
				Permission: c.GetRoleName(),
			}
			result = append(result, collaborator)
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return result, true
}

// tryListRepoPendingInvitations lists pending repository invitations.
func tryListRepoPendingInvitations(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) ([]PendingInvitation, bool) {
	var result []PendingInvitation
	opts := &github.ListOptions{PerPage: 100}

	for {
		invitations, resp, err := client.Repositories.ListInvitations(ctx, org, repo, opts)
		if handleAPIError(resp, err, "repo_pending_invitations", meta) {
			return nil, false
		}

		for _, inv := range invitations {
			invitation := PendingInvitation{
				Role:      inv.GetPermissions(),
				CreatedAt: inv.GetCreatedAt().Format("2006-01-02T15:04:05Z"),
			}
			if inv.Invitee != nil {
				invitation.Login = inv.Invitee.GetLogin()
				invitation.Email = inv.Invitee.GetEmail()
			}
			if inv.Inviter != nil {
				invitation.Inviter = inv.Inviter.GetLogin()
			}
			result = append(result, invitation)
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return result, true
}

// tryCountRepoDirectCollaborators counts direct collaborators (bypassing teams).
func tryCountRepoDirectCollaborators(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (int, bool) {
	var count int
	opts := &github.ListCollaboratorsOptions{
		Affiliation: "direct",
		ListOptions: github.ListOptions{PerPage: 100},
	}

	for {
		collaborators, resp, err := client.Repositories.ListCollaborators(ctx, org, repo, opts)
		if handleAPIError(resp, err, "repo_direct_collaborators_count", meta) {
			return 0, false
		}
		count += len(collaborators)

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return count, true
}

// tryListRepoTeamPermissions lists team permissions.
func tryListRepoTeamPermissions(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) ([]TeamPermission, bool) {
	var result []TeamPermission
	opts := &github.ListOptions{PerPage: 100}

	for {
		teams, resp, err := client.Repositories.ListTeams(ctx, org, repo, opts)
		if handleAPIError(resp, err, "repo_team_permissions", meta) {
			return nil, false
		}

		for _, team := range teams {
			result = append(result, TeamPermission{
				Name:       team.GetName(),
				Permission: team.GetPermission(),
			})
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return result, true
}

// tryCountRepoSecretScanningAlerts counts open secret scanning alerts.
func tryCountRepoSecretScanningAlerts(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (*AlertCount, bool) {
	var count int
	opts := &github.SecretScanningAlertListOptions{
		State:       "open",
		ListOptions: github.ListOptions{PerPage: 100},
	}

	for {
		alerts, resp, err := client.SecretScanning.ListAlertsForRepo(ctx, org, repo, opts)
		if handleAPIError(resp, err, "repo_secret_scanning_alerts", meta) {
			return nil, false
		}
		count += len(alerts)

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return &AlertCount{Open: count}, true
}

// tryCountRepoDependabotAlerts counts open Dependabot alerts with severity breakdown.
func tryCountRepoDependabotAlerts(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (*DependabotAlertCount, bool) {
	opts := &github.ListAlertsOptions{
		State:       github.Ptr("open"),
		ListOptions: github.ListOptions{PerPage: 100},
	}

	// Count by severity
	var total, critical, high, medium, low int

	for {
		alerts, resp, err := client.Dependabot.ListRepoAlerts(ctx, org, repo, opts)
		if handleAPIError(resp, err, "repo_dependabot_alerts", meta) {
			return nil, false
		}

		total += len(alerts)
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

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	severity := &DependabotAlertSeverity{}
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
		Open: total,
	}

	if cmp.Or(critical, high, medium, low) > 0 {
		result.Severity = severity
	}

	return result, true
}

// tryCountRepoCodeScanningAlerts counts open code scanning alerts with severity breakdown.
func tryCountRepoCodeScanningAlerts(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) (*CodeScanningAlertCount, bool) {
	opts := &github.AlertListOptions{
		State:       "open",
		ListOptions: github.ListOptions{PerPage: 100},
	}

	// Count by severity
	var total, critical, high, medium, low, warning, note int

	for {
		alerts, resp, err := client.CodeScanning.ListAlertsForRepo(ctx, org, repo, opts)
		if handleAPIError(resp, err, "repo_code_scanning_alerts", meta) {
			return nil, false
		}

		total += len(alerts)
		for _, alert := range alerts {
			// Count by security severity level (critical/high/medium/low)
			if alert.Rule != nil && alert.Rule.SecuritySeverityLevel != nil {
				switch *alert.Rule.SecuritySeverityLevel {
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
			// Also track rule severity (warning/note/error)
			if alert.Rule != nil && alert.Rule.Severity != nil {
				switch *alert.Rule.Severity {
				case "warning":
					warning++
				case "note":
					note++
				}
			}
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		opts.ListOptions.Page = resp.NextPage
	}

	severity := &CodeScanningAlertSeverity{}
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
	if warning > 0 {
		severity.Warning = &warning
	}
	if note > 0 {
		severity.Note = &note
	}

	result := &CodeScanningAlertCount{
		Open: total,
	}

	if cmp.Or(critical, high, medium, low, warning, note) > 0 {
		result.Severity = severity
	}

	return result, true
}

// tryListRepoEnvironments lists deployment environments with protection details.
func tryListRepoEnvironments(ctx context.Context, client *github.Client, org, repo string, meta *CollectionMetadata) ([]Environment, bool) {
	opts := &github.EnvironmentListOptions{
		ListOptions: github.ListOptions{PerPage: 100},
	}

	var result []Environment

	for {
		envResp, resp, err := client.Repositories.ListEnvironments(ctx, org, repo, opts)
		if handleAPIError(resp, err, "repo_environments", meta) {
			return nil, false
		}

		if envResp == nil || envResp.Environments == nil {
			break
		}

		for _, env := range envResp.Environments {
			environment := Environment{
				Name:      env.GetName(),
				WaitTimer: env.GetWaitTimer(),
			}

			// Protection rules
			if env.ProtectionRules == nil {
				result = append(result, environment)
				continue
			}

			environment.ProtectionRulesCount = len(env.ProtectionRules)

			// Count required reviewers
			for _, rule := range env.ProtectionRules {
				if rule.Type == nil || *rule.Type != "required_reviewers" {
					continue
				}
				environment.RequiredReviewersCount += len(rule.Reviewers)
			}

			// Check for prevent_self_review across all protection rules
			for _, rule := range env.ProtectionRules {
				if rule.PreventSelfReview != nil && *rule.PreventSelfReview {
					preventSelfReview := true
					environment.PreventSelfReview = &preventSelfReview
					break // Only need to find one
				}
			}

			// Deployment branch policy
			if env.DeploymentBranchPolicy != nil {
				if protected := env.DeploymentBranchPolicy.ProtectedBranches; protected != nil && *protected {
					policy := "protected_branches"
					environment.DeploymentBranchPolicy = &policy
				} else if custom := env.DeploymentBranchPolicy.CustomBranchPolicies; custom != nil && *custom {
					policy := "custom"
					environment.DeploymentBranchPolicy = &policy
					customPolicies := true
					environment.CustomBranchPolicies = &customPolicies
				} else {
					policy := "all"
					environment.DeploymentBranchPolicy = &policy
				}
			}

			result = append(result, environment)
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return result, true
}
