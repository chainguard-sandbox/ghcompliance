package collector

import (
	"context"
	"fmt"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"

	"github.com/chainguard-sandbox/ghcompliance/internal/version"
)

// finalizeScanStatus sets meta.ScanStatus from the accumulated warnings.
// If hardFailure is true, the status is ScanStatusFailed regardless of
// warnings — reserved for when the base API call did not return data,
// leaving the controls struct empty.
//
// See docs/spec/collector.md §2.5. The closed set of values lives on
// the ScanStatus named type in types.go so the compiler refuses any
// literal outside the enumeration.
func finalizeScanStatus(meta *CollectionMetadata, hardFailure bool) {
	switch {
	case hardFailure:
		meta.ScanStatus = ScanStatusFailed
	case len(meta.Warnings) > 0:
		meta.ScanStatus = ScanStatusPartial
	default:
		meta.ScanStatus = ScanStatusComplete
	}
}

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
// Set opts.Sensitive to collect identity-level PII (collaborator lists,
// invitation emails, fine-grained PAT details); without it only counts are collected.
func CollectOrg(ctx context.Context, client *github.Client, org string, logger *clog.Logger, opts CollectorOptions) (*OrgControls, error) {
	startTime := time.Now()

	controls := &OrgControls{
		CollectedAt:  time.Now().UTC().Truncate(time.Second),
		Version:      version.Version,
		GitCommit:    version.GitCommit,
		Organization: org,
		CollectionMeta: &CollectionMetadata{
			// ScanStatus is finalized at function exit by finalizeScanStatus;
			// keep the slice initialized so JSON marshals consistently.
			Warnings: []CollectionWarning{},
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
			addWarning(controls.CollectionMeta, "PERMISSION_DENIED", "organization",
				fmt.Sprintf("HTTP %d on Organizations.Get: %v", resp.StatusCode, err))
			finalizeScanStatus(controls.CollectionMeta, true)
			controls.CollectionMeta.DurationMS = time.Since(startTime).Milliseconds()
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

	// Outside collaborators count - always collected (aggregate, no PII)
	if count, ok := tryCountOrgOutsideCollaborators(ctx, client, org, controls.CollectionMeta); ok {
		controls.OutsideCollaboratorsCount = &count
	}

	// Outside collaborators list (includes login, permission, 2FA status — PII)
	if opts.Sensitive {
		if collaborators, ok := tryListOrgOutsideCollaborators(ctx, client, org, controls.CollectionMeta); ok {
			controls.OutsideCollaborators = collaborators
		}
	}

	// Pending invitations (includes email addresses — PII)
	if opts.Sensitive {
		if invitations, ok := tryListOrgPendingInvitations(ctx, client, org, controls.CollectionMeta); ok {
			controls.PendingInvitations = invitations
		}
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

	// Fine-grained personal access tokens (includes owner, permissions, last-used — PII)
	if opts.Sensitive {
		if pats, ok := tryListOrgFineGrainedPATs(ctx, client, org, controls.CollectionMeta); ok {
			controls.PersonalAccessTokens = pats
			count := len(pats)
			controls.PersonalAccessTokensCount = &count
		}
	}

	// Finalize metadata
	controls.CollectionMeta.DurationMS = time.Since(startTime).Milliseconds()
	finalizeScanStatus(controls.CollectionMeta, false)
	// Org-level API-call counting is not wired (CollectOrg does not use the
	// counting client); CollectionMeta.APICallsCount stays 0 here. The
	// fields_collected/fields_attempted metrics were removed under I2 — see
	// the CollectionMetadata docstring in types.go.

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
			collaborator := ExternalCollaborator{
				Login:      c.GetLogin(),
				Permission: c.GetRoleName(),
			}
			if c.TwoFactorAuthentication != nil {
				collaborator.TwoFactorEnabled = c.TwoFactorAuthentication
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
			invitation := PendingInvitation{
				Role:      inv.GetRole(),
				CreatedAt: inv.GetCreatedAt().Format("2006-01-02T15:04:05Z"),
			}
			if inv.Login != nil {
				invitation.Login = *inv.Login
			}
			if inv.Email != nil {
				invitation.Email = *inv.Email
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

		for _, apiConfig := range configs {
			config := CodeSecurityConfiguration{
				Name:              apiConfig.Name,
				Description:       apiConfig.Description,
				TargetType:        apiConfig.GetTargetType(),
				EnforcementStatus: apiConfig.GetEnforcement(),
			}

			// Security features
			if apiConfig.SecretScanning != nil {
				config.SecretScanning = apiConfig.SecretScanning
			}
			if apiConfig.SecretScanningPushProtection != nil {
				config.SecretScanningPushProtection = apiConfig.SecretScanningPushProtection
			}
			if apiConfig.DependabotAlerts != nil {
				config.DependabotAlerts = apiConfig.DependabotAlerts
			}
			if apiConfig.DependabotSecurityUpdates != nil {
				config.DependabotSecurityUpdates = apiConfig.DependabotSecurityUpdates
			}
			if apiConfig.CodeScanningDefaultSetup != nil {
				config.CodeScanningDefaultSetup = apiConfig.CodeScanningDefaultSetup
			}
			if apiConfig.PrivateVulnerabilityReporting != nil {
				config.PrivateVulnerabilityReporting = apiConfig.PrivateVulnerabilityReporting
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

// tryListOrgRepositoryRulesets lists organization-wide repository rulesets with detailed rules.
func tryListOrgRepositoryRulesets(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) ([]Ruleset, bool) {
	var result []Ruleset
	opts := &github.ListOptions{PerPage: 100}

	for {
		rulesets, resp, err := client.Organizations.GetAllRepositoryRulesets(ctx, org, opts)
		if handleAPIError(resp, err, "org_repository_rulesets", meta) {
			return nil, false
		}

		for _, rulesetSummary := range rulesets {
			// Fetch full ruleset details to get rules
			fullRuleset, resp, err := client.Organizations.GetRepositoryRuleset(ctx, org, rulesetSummary.GetID())
			if handleAPIError(resp, err, "org_repository_ruleset_details", meta) || fullRuleset == nil {
				// If we can't get details, include summary only
				result = append(result, Ruleset{
					ID:          rulesetSummary.GetID(),
					Name:        rulesetSummary.Name,
					Enforcement: string(rulesetSummary.Enforcement),
					Target:      getTarget(rulesetSummary.Target),
					Source:      "Organization",
				})
				continue
			}

			// Extract detailed ruleset information
			ruleset := extractRulesetDetails(fullRuleset, "Organization")
			result = append(result, ruleset)
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return result, true
}

// extractRulesetDetails extracts detailed rule information from a full ruleset.
func extractRulesetDetails(rs *github.RepositoryRuleset, source string) Ruleset {
	ruleset := Ruleset{
		ID:          rs.GetID(),
		Name:        rs.Name,
		Enforcement: string(rs.Enforcement),
		Target:      getTarget(rs.Target),
		Source:      source,
	}

	if rs.Rules == nil {
		return ruleset
	}

	var ruleTypes []string
	var branchPatterns []string
	var tagPatterns []string
	var statusChecks []string
	var workflows []string
	var reviewCount *int

	rules := rs.Rules

	// Check each rule type and extract details
	if rules.Creation != nil {
		ruleTypes = append(ruleTypes, "creation")
	}
	if rules.Update != nil {
		ruleTypes = append(ruleTypes, "update")
	}
	if rules.Deletion != nil {
		ruleTypes = append(ruleTypes, "deletion")
	}
	if rules.RequiredLinearHistory != nil {
		ruleTypes = append(ruleTypes, "required_linear_history")
	}
	if rules.RequiredSignatures != nil {
		ruleTypes = append(ruleTypes, "required_signatures")
	}
	if rules.NonFastForward != nil {
		ruleTypes = append(ruleTypes, "non_fast_forward")
	}

	// Branch name pattern
	if rules.BranchNamePattern != nil {
		ruleTypes = append(ruleTypes, "branch_name_pattern")
		branchPatterns = append(branchPatterns, string(rules.BranchNamePattern.Operator))
		if rules.BranchNamePattern.Pattern != "" {
			branchPatterns = append(branchPatterns, rules.BranchNamePattern.Pattern)
		}
	}

	// Tag name pattern
	if rules.TagNamePattern != nil {
		ruleTypes = append(ruleTypes, "tag_name_pattern")
		tagPatterns = append(tagPatterns, string(rules.TagNamePattern.Operator))
		if rules.TagNamePattern.Pattern != "" {
			tagPatterns = append(tagPatterns, rules.TagNamePattern.Pattern)
		}
	}

	// Pull request
	if rules.PullRequest != nil {
		ruleTypes = append(ruleTypes, "pull_request")
		if count := rules.PullRequest.RequiredApprovingReviewCount; count > 0 {
			reviewCount = &count
		}
	}

	// Required status checks
	if rules.RequiredStatusChecks != nil {
		ruleTypes = append(ruleTypes, "required_status_checks")
		if checks := rules.RequiredStatusChecks.RequiredStatusChecks; checks != nil {
			for _, check := range checks {
				if check.Context != "" {
					statusChecks = append(statusChecks, check.Context)
				}
			}
		}
	}

	// Required workflows
	if rules.Workflows != nil {
		ruleTypes = append(ruleTypes, "workflows")
		if workflowList := rules.Workflows.Workflows; workflowList != nil {
			for _, workflow := range workflowList {
				if workflow.Path != "" {
					workflows = append(workflows, workflow.Path)
				}
			}
		}
	}

	// Populate collected details
	if len(ruleTypes) > 0 {
		ruleset.RuleTypes = ruleTypes
	}
	if len(branchPatterns) > 0 {
		ruleset.BranchNamePatterns = branchPatterns
	}
	if len(tagPatterns) > 0 {
		ruleset.TagNamePatterns = tagPatterns
	}
	if reviewCount != nil {
		ruleset.RequiredApprovingReviewCount = reviewCount
	}
	if len(statusChecks) > 0 {
		ruleset.RequiredStatusChecks = statusChecks
	}
	if len(workflows) > 0 {
		ruleset.RequiredWorkflows = workflows
	}

	return ruleset
}

// tryListOrgFineGrainedPATs lists fine-grained personal access tokens approved for the org.
// Requires org owner role — returns (nil, false) with a warning if permission denied.
func tryListOrgFineGrainedPATs(ctx context.Context, client *github.Client, org string, meta *CollectionMetadata) ([]FineGrainedPAT, bool) {
	var result []FineGrainedPAT
	opts := &github.ListFineGrainedPATOptions{
		ListOptions: github.ListOptions{PerPage: 100},
	}

	for {
		pats, resp, err := client.Organizations.ListFineGrainedPersonalAccessTokens(ctx, org, opts)
		if handleAPIError(resp, err, "org_personal_access_tokens", meta) {
			return nil, false
		}

		for _, pat := range pats {
			token := FineGrainedPAT{
				ID:                  pat.GetID(),
				TokenName:           pat.GetTokenName(),
				RepositorySelection: pat.GetRepositorySelection(),
				TokenExpired:        pat.GetTokenExpired(),
			}
			if pat.Owner != nil {
				token.Owner = pat.Owner.GetLogin()
			}
			if !pat.GetTokenExpiresAt().IsZero() {
				token.TokenExpiresAt = pat.GetTokenExpiresAt().Format("2006-01-02T15:04:05Z")
			}
			if !pat.GetTokenLastUsedAt().IsZero() {
				token.TokenLastUsedAt = pat.GetTokenLastUsedAt().Format("2006-01-02T15:04:05Z")
			}
			if !pat.GetAccessGrantedAt().IsZero() {
				token.AccessGrantedAt = pat.GetAccessGrantedAt().Format("2006-01-02T15:04:05Z")
			}
			if perms := pat.GetPermissions(); perms != nil {
				token.Permissions = &FineGrainedPATPermissions{
					Org:   perms.GetOrg(),
					Repo:  perms.GetRepo(),
					Other: perms.GetOther(),
				}
			}
			result = append(result, token)
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		setPaginationNextPage(opts, resp.NextPage)
	}

	return result, true
}

// getTarget safely extracts the target value.
func getTarget(target *github.RulesetTarget) string {
	if target == nil {
		return ""
	}
	return string(*target)
}
