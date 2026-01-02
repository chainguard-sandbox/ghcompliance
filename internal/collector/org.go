package collector

import (
	"context"
	"fmt"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"

	"github.com/chainguard-sandbox/ghcompliance/internal/version"
)

// addWarning adds a warning to collection metadata.
func addWarning(meta *CollectionMetadata, code, field, message string) {
	meta.Warnings = append(meta.Warnings, CollectionWarning{
		Code:    code,
		Field:   field,
		Message: message,
	})
}

// handleAPIError checks for API errors and adds warnings.
// Returns true if caller should skip (permission denied or error).
func handleAPIError(resp *github.Response, err error, field string, meta *CollectionMetadata) bool {
	if err == nil {
		return false
	}

	// Permission denied (403/404)
	if resp != nil && (resp.StatusCode == 403 || resp.StatusCode == 404) {
		addWarning(meta, "PERMISSION_DENIED", field,
			fmt.Sprintf("HTTP %d: %v", resp.StatusCode, err))
		return true
	}

	// Other API errors
	addWarning(meta, "API_ERROR", field, fmt.Sprintf("%v", err))
	return true
}

// CollectOrg collects organization-level controls.
// Uses try-pattern: gracefully handles permission denied (403/404).
// Missing permissions result in omitted fields (not errors).
func CollectOrg(ctx context.Context, client *github.Client, org string, logger *clog.Logger) (*OrgControls, error) {
	startTime := time.Now()

	controls := &OrgControls{
		CollectedAt:  time.Now().UTC().Truncate(time.Second),
		Version:      version.Version,
		GitCommit:    version.GitCommit,
		Organization: org,
		CollectionMeta: &CollectionMetadata{
			ScanStatus: "complete",
			Warnings:   []CollectionWarning{},
		},
	}

	// Get base org data
	orgData, resp, err := client.Organizations.Get(ctx, org)
	if err != nil {
		if resp != nil && (resp.StatusCode == 403 || resp.StatusCode == 404) {
			logger.WarnContext(ctx, "insufficient permissions to access org settings",
				"org", org,
				"status", resp.StatusCode,
			)
			return controls, nil // Return empty controls
		}
		return nil, err
	}

	// Member permissions
	controls.DefaultMemberPermission = orgData.GetDefaultRepoPermission()
	controls.MemberCanCreateRepos = orgData.GetMembersCanCreateRepos()
	controls.MemberCanCreatePublicRepos = orgData.MembersCanCreatePublicRepos
	controls.MemberCanCreatePrivateRepos = orgData.MembersCanCreatePrivateRepos
	controls.MemberCanCreateInternalRepos = orgData.MembersCanCreateInternalRepos
	controls.MemberCanForkPrivateRepos = orgData.MembersCanForkPrivateRepos
	controls.MemberCanDeleteRepos = orgData.MembersCanDeleteRepositories
	controls.MemberCanInviteCollaborators = orgData.GetMembersCanInviteOutsideCollaborators()
	controls.MemberCanCreatePages = orgData.MembersCanCreatePages

	// Security settings
	controls.TwoFactorRequired = orgData.GetTwoFactorRequirementEnabled()
	controls.WebCommitSignoffRequired = orgData.WebCommitSignoffRequired
	controls.AdvancedSecurityEnabledForNewRepos = orgData.AdvancedSecurityEnabledForNewRepos
	controls.DependabotAlertsEnabledForNewRepos = orgData.GetDependabotAlertsEnabledForNewRepos()
	controls.DependabotSecurityUpdatesEnabledForNewRepos = orgData.GetDependabotSecurityUpdatesEnabledForNewRepos()
	controls.DependencyGraphEnabledForNewRepos = orgData.DependencyGraphEnabledForNewRepos
	controls.SecretScanningEnabledForNewRepos = orgData.GetSecretScanningEnabledForNewRepos()
	controls.SecretScanningPushProtectionEnabledForNewRepos = orgData.GetSecretScanningPushProtectionEnabledForNewRepos()
	controls.SecretScanningValidityChecksEnabled = orgData.SecretScanningValidityChecksEnabled

	// Security manager teams (requires org admin)
	if teams, ok := tryListSecurityManagerTeams(ctx, client, org, controls.CollectionMeta); ok {
		controls.SecurityManagerTeams = teams
	}

	// Org Actions permissions
	if actionsPerms, ok := tryGetOrgActionsPermissions(ctx, client, org, controls.CollectionMeta); ok {
		controls.ActionsPermissions = actionsPerms
	}

	// Org webhooks count
	if count, ok := tryCountOrgWebhooks(ctx, client, org, controls.CollectionMeta); ok {
		controls.WebhooksCount = &count
	}

	// Outside collaborators count
	if count, ok := tryCountOrgOutsideCollaborators(ctx, client, org, controls.CollectionMeta); ok {
		controls.OutsideCollaboratorsCount = &count
	}

	// GitHub Apps
	if apps, ok := tryListGitHubApps(ctx, client, org, controls.CollectionMeta); ok {
		controls.GitHubApps = apps
	}

	// Finalize metadata
	controls.CollectionMeta.DurationMS = time.Since(startTime).Milliseconds()
	// TODO: Track fields_collected, fields_attempted, api_calls_made

	return controls, nil
}

// tryListSecurityManagerTeams lists security manager teams.
// Returns (teams, true) on success, (nil, false) on permission denied.
func tryListSecurityManagerTeams(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) ([]string, bool) {
	//nolint:staticcheck // SA1019: deprecated but replacement requires role ID lookup
	teams, resp, err := client.Organizations.ListSecurityManagerTeams(ctx, org)
	if handleAPIError(resp, err, "security_manager_teams", meta) {
		return nil, false
	}

	names := make([]string, 0, len(teams))
	for _, team := range teams {
		names = append(names, team.GetName())
	}

	return names, true
}

// tryGetOrgActionsPermissions gets organization-wide Actions permissions.
func tryGetOrgActionsPermissions(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) (*OrgActionsPermissions, bool) {
	perms, resp, err := client.Actions.GetActionsPermissions(ctx, org)
	if handleAPIError(resp, err, "actions_permissions", meta) {
		return nil, false
	}

	if perms == nil {
		return nil, false
	}

	return &OrgActionsPermissions{
		EnabledRepositories: perms.EnabledRepositories,
		AllowedActions:      perms.AllowedActions,
	}, true
}

// tryCountOrgWebhooks counts organization webhooks.
func tryCountOrgWebhooks(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) (int, bool) {
	hooks, resp, err := client.Organizations.ListHooks(ctx, org, &github.ListOptions{PerPage: 100})
	if handleAPIError(resp, err, "webhooks_count", meta) {
		return 0, false
	}

	return len(hooks), true
}

// tryCountOrgOutsideCollaborators counts outside collaborators.
func tryCountOrgOutsideCollaborators(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) (int, bool) {
	collaborators, resp, err := client.Organizations.ListOutsideCollaborators(ctx, org, &github.ListOutsideCollaboratorsOptions{
		ListOptions: github.ListOptions{PerPage: 100},
	})
	if handleAPIError(resp, err, "outside_collaborators_count", meta) {
		return 0, false
	}

	return len(collaborators), true
}

// tryListGitHubApps lists installed GitHub Apps.
func tryListGitHubApps(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) ([]string, bool) {
	installations, resp, err := client.Organizations.ListInstallations(ctx, org, &github.ListOptions{PerPage: 100})
	if handleAPIError(resp, err, "github_apps", meta) {
		return nil, false
	}

	if installations == nil || installations.Installations == nil {
		return nil, false
	}

	apps := make([]string, 0, len(installations.Installations))
	for _, install := range installations.Installations {
		if install.AppSlug != nil {
			apps = append(apps, *install.AppSlug)
		}
	}

	return apps, true
}
