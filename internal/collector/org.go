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
	if teams, ok := tryListOrgSecurityManagerTeams(ctx, client, org, controls.CollectionMeta); ok {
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

	// Outside collaborators count - explicit API call ensures count accuracy even if
	// list collection fails or is truncated due to permissions or rate limiting
	if count, ok := tryCountOrgOutsideCollaborators(ctx, client, org, controls.CollectionMeta); ok {
		controls.OutsideCollaboratorsCount = &count
	}

	// Outside collaborators (list with details)
	if collaborators, ok := tryListOrgOutsideCollaborators(ctx, client, org, controls.CollectionMeta); ok {
		controls.OutsideCollaborators = collaborators
	}

	// Pending invitations
	if invitations, ok := tryListOrgPendingInvitations(ctx, client, org, controls.CollectionMeta); ok {
		controls.PendingInvitations = invitations
	}

	// GitHub Apps
	if apps, ok := tryListOrgGitHubApps(ctx, client, org, controls.CollectionMeta); ok {
		controls.GitHubApps = apps
	}

	// Code security configurations
	if configs, ok := tryListOrgCodeSecurityConfigurations(ctx, client, org, controls.CollectionMeta); ok {
		controls.CodeSecurityConfigurations = configs
	}

	// Org-level repository rulesets
	if rulesets, ok := tryListOrgRepositoryRulesets(ctx, client, org, controls.CollectionMeta); ok {
		controls.RepositoryRulesets = rulesets
	}

	// Finalize metadata
	controls.CollectionMeta.DurationMS = time.Since(startTime).Milliseconds()
	// TODO: Track fields_collected, fields_attempted, api_calls_made

	return controls, nil
}

// tryListOrgSecurityManagerTeams lists security manager teams.
// Returns (teams, true) on success, (nil, false) on permission denied.
func tryListOrgSecurityManagerTeams(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) ([]string, bool) {
	//nolint:staticcheck // SA1019: deprecated but replacement requires role ID lookup
	teams, resp, err := client.Organizations.ListSecurityManagerTeams(ctx, org)
	if handleAPIError(resp, err, "org_security_manager_teams", meta) {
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
	if handleAPIError(resp, err, "org_actions_permissions", meta) {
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
	var count int
	opts := &github.ListOptions{PerPage: 100}

	for {
		hooks, resp, err := client.Organizations.ListHooks(ctx, org, opts)
		if handleAPIError(resp, err, "org_webhooks_count", meta) {
			return 0, false
		}
		count += len(hooks)

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return count, true
}

// tryCountOrgOutsideCollaborators counts outside collaborators.
func tryCountOrgOutsideCollaborators(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) (int, bool) {
	var count int
	opts := &github.ListOutsideCollaboratorsOptions{
		ListOptions: github.ListOptions{PerPage: 100},
	}

	for {
		collaborators, resp, err := client.Organizations.ListOutsideCollaborators(ctx, org, opts)
		if handleAPIError(resp, err, "org_outside_collaborators_count", meta) {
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

// tryListOrgOutsideCollaborators lists outside collaborators with details.
func tryListOrgOutsideCollaborators(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) ([]ExternalCollaborator, bool) {
	var result []ExternalCollaborator
	opts := &github.ListOutsideCollaboratorsOptions{
		ListOptions: github.ListOptions{PerPage: 100},
	}

	for {
		collaborators, resp, err := client.Organizations.ListOutsideCollaborators(ctx, org, opts)
		if handleAPIError(resp, err, "org_outside_collaborators", meta) {
			return nil, false
		}

		for _, c := range collaborators {
			ec := ExternalCollaborator{
				Login:      c.GetLogin(),
				Permission: c.GetRoleName(),
			}
			if c.TwoFactorAuthentication != nil {
				ec.TwoFactorEnabled = c.TwoFactorAuthentication
			}
			result = append(result, ec)
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return result, true
}

// tryListOrgPendingInvitations lists pending organization invitations.
func tryListOrgPendingInvitations(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) ([]PendingInvitation, bool) {
	var result []PendingInvitation
	opts := &github.ListOptions{PerPage: 100}

	for {
		invitations, resp, err := client.Organizations.ListPendingOrgInvitations(ctx, org, opts)
		if handleAPIError(resp, err, "org_pending_invitations", meta) {
			return nil, false
		}

		for _, inv := range invitations {
			pi := PendingInvitation{
				Role:      inv.GetRole(),
				CreatedAt: inv.GetCreatedAt().Format("2006-01-02T15:04:05Z"),
			}
			if inv.Login != nil {
				pi.Login = *inv.Login
			}
			if inv.Email != nil {
				pi.Email = *inv.Email
			}
			if inv.Inviter != nil {
				pi.Inviter = inv.Inviter.GetLogin()
			}
			result = append(result, pi)
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return result, true
}

// tryListOrgGitHubApps lists installed GitHub Apps.
func tryListOrgGitHubApps(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) ([]string, bool) {
	var apps []string
	opts := &github.ListOptions{PerPage: 100}

	for {
		installations, resp, err := client.Organizations.ListInstallations(ctx, org, opts)
		if handleAPIError(resp, err, "org_github_apps", meta) {
			return nil, false
		}

		if installations != nil && installations.Installations != nil {
			for _, install := range installations.Installations {
				if install.AppSlug != nil {
					apps = append(apps, *install.AppSlug)
				}
			}
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return apps, true
}

// tryListOrgCodeSecurityConfigurations lists code security configurations.
func tryListOrgCodeSecurityConfigurations(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) ([]CodeSecurityConfiguration, bool) {
	perPage := 100
	opts := &github.ListOrgCodeSecurityConfigurationOptions{
		PerPage: &perPage,
	}

	var result []CodeSecurityConfiguration

	for {
		configs, resp, err := client.Organizations.ListCodeSecurityConfigurations(ctx, org, opts)
		if handleAPIError(resp, err, "org_code_security_configurations", meta) {
			return nil, false
		}

		for _, cfg := range configs {
			config := CodeSecurityConfiguration{
				Name:              cfg.Name,
				Description:       cfg.Description,
				TargetType:        cfg.GetTargetType(),
				EnforcementStatus: cfg.GetEnforcement(),
			}

			// Security features
			if cfg.SecretScanning != nil {
				config.SecretScanning = cfg.SecretScanning
			}
			if cfg.SecretScanningPushProtection != nil {
				config.SecretScanningPushProtection = cfg.SecretScanningPushProtection
			}
			if cfg.DependabotAlerts != nil {
				config.DependabotAlerts = cfg.DependabotAlerts
			}
			if cfg.DependabotSecurityUpdates != nil {
				config.DependabotSecurityUpdates = cfg.DependabotSecurityUpdates
			}
			if cfg.CodeScanningDefaultSetup != nil {
				config.CodeScanningDefaultSetup = cfg.CodeScanningDefaultSetup
			}
			if cfg.PrivateVulnerabilityReporting != nil {
				config.PrivateVulnerabilityReporting = cfg.PrivateVulnerabilityReporting
			}

			result = append(result, config)
		}

		if resp == nil || resp.After == "" {
			break
		}
		opts.After = &resp.After
	}

	return result, true
}

// tryListOrgRepositoryRulesets lists organization-wide repository rulesets.
func tryListOrgRepositoryRulesets(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) ([]Ruleset, bool) {
	var result []Ruleset
	opts := &github.ListOptions{PerPage: 100}

	for {
		rulesets, resp, err := client.Organizations.GetAllRepositoryRulesets(ctx, org, opts)
		if handleAPIError(resp, err, "org_repository_rulesets", meta) {
			return nil, false
		}

		for _, rs := range rulesets {
			result = append(result, Ruleset{
				Name:        rs.Name,
				Enforcement: string(rs.Enforcement),
				Source:      "Organization",
			})
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}

	return result, true
}
