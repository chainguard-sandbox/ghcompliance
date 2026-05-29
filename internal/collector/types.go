// Package collector provides functions for collecting GitHub organization and repository controls.
package collector

import "time"

// CollectorOptions controls optional collection behavior.
type CollectorOptions struct {
	// Sensitive enables collection of identity-level PII: outside collaborator
	// lists (including individual 2FA status), pending invitation email addresses,
	// and fine-grained PAT details (owner, permissions, last-used timestamps).
	// Without this flag, only aggregate counts are collected for these fields.
	// Counts are always collected regardless of this setting.
	Sensitive bool
}

// ScanStatus is a closed enumeration of collection outcomes.
// See docs/spec/collector.md §2.5 for the contract.
type ScanStatus string

const (
	ScanStatusComplete ScanStatus = "complete"
	ScanStatusPartial  ScanStatus = "partial"
	ScanStatusFailed   ScanStatus = "failed"
)

// CollectionMetadata contains information about the collection process.
//
// Historically this struct declared FieldsCollected, FieldsAttempted,
// CompletenessRatio, and APICallsMade — none of which was ever written.
// They were removed as part of invariant I2: a structurally-always-zero
// metric is a lie in waiting. APICallsCount is the successor to APICallsMade;
// unlike its predecessor it is always written (see newCountingClient).
type CollectionMetadata struct {
	ScanStatus    ScanStatus          `json:"scan_status"`
	DurationMS    int64               `json:"duration_ms"`
	APICallsCount int                 `json:"api_calls_count,omitempty"`
	Warnings      []CollectionWarning `json:"warnings,omitempty"`
}

// CollectionWarning represents a non-fatal issue during collection.
type CollectionWarning struct {
	Code    string `json:"code"` // PERMISSION_DENIED, FEATURE_UNAVAILABLE, API_ERROR
	Field   string `json:"field"`
	Message string `json:"message"`
}

// Invariant for *bool fields throughout this file:
//
//	A *bool field is nil iff the control could not be observed
//	(permission denied, feature unavailable, or API error).
//	A non-nil pointer is a fact: the value reflects the live GitHub setting.
//
// This invariant is what the policy evaluator relies on to distinguish
// OutcomeFail (observed and violating) from OutcomeUnknown (could not observe).
// Concrete bool fields below — e.g. TwoFactorRequired, MemberCanCreateRepos —
// are presumed always observable; collector code MUST NOT silently fall back
// to the zero value if the underlying API call fails. Convert to *bool before
// adding to a policy rule rather than recording a false negative.

// OrgControls represents organization-level security and configuration settings.
// Uses pointer fields with omitempty tags to distinguish between "explicitly false"
// and "no permission to view".
type OrgControls struct {
	// Metadata (sorted first in JSON)
	CollectedAt    time.Time           `json:"collected_at"`
	Version        string              `json:"version"`
	GitCommit      string              `json:"git_commit"`
	Organization   string              `json:"organization"`
	CollectionMeta *CollectionMetadata `json:"_collection_metadata,omitempty"`

	// Member permissions
	DefaultMemberPermission      string `json:"default_member_permission"`
	MemberCanCreateRepos         bool   `json:"member_can_create_repos"`
	MemberCanCreatePublicRepos   *bool  `json:"member_can_create_public_repos,omitempty"`
	MemberCanCreatePrivateRepos  *bool  `json:"member_can_create_private_repos,omitempty"`
	MemberCanCreateInternalRepos *bool  `json:"member_can_create_internal_repos,omitempty"`
	MemberCanForkPrivateRepos    *bool  `json:"member_can_fork_private_repos,omitempty"`
	MemberCanDeleteRepos         *bool  `json:"member_can_delete_repos,omitempty"`
	MemberCanInviteCollaborators bool   `json:"member_can_invite_collaborators"`
	MemberCanCreatePages         *bool  `json:"member_can_create_pages,omitempty"`

	// Security defaults for new repos.
	// Concrete bool fields below are presumed always-observable per the
	// invariant in this file: a *bool nil means unobservable; a concrete
	// bool means observed. `omitempty` is NOT used on the concrete bools
	// — a JSON-absent field is reserved for "not collected", not for
	// "observed false."
	TwoFactorRequired                              bool     `json:"two_factor_required"`
	WebCommitSignoffRequired                       *bool    `json:"web_commit_signoff_required,omitempty"`
	AdvancedSecurityEnabledForNewRepos             *bool    `json:"advanced_security_enabled_for_new_repos,omitempty"`
	DependabotAlertsEnabledForNewRepos             bool     `json:"dependabot_alerts_enabled_for_new_repos"`
	DependabotSecurityUpdatesEnabledForNewRepos    bool     `json:"dependabot_security_updates_enabled_for_new_repos"`
	DependencyGraphEnabledForNewRepos              *bool    `json:"dependency_graph_enabled_for_new_repos,omitempty"`
	SecretScanningEnabledForNewRepos               bool     `json:"secret_scanning_enabled_for_new_repos"`
	SecretScanningPushProtectionEnabledForNewRepos bool     `json:"secret_scanning_push_protection_enabled_for_new_repos"`
	SecretScanningValidityChecksEnabled            *bool    `json:"secret_scanning_validity_checks_enabled,omitempty"`
	SecurityManagerTeams                           []string `json:"security_manager_teams,omitempty"`

	// Org-level additional data (requires separate API calls)
	ActionsPermissions         *OrgActionsPermissions      `json:"actions_permissions,omitempty"`
	WebhooksCount              *int                        `json:"webhooks_count,omitempty"`
	OutsideCollaboratorsCount  *int                        `json:"outside_collaborators_count,omitempty"`
	OutsideCollaborators       []ExternalCollaborator      `json:"outside_collaborators,omitempty"`
	PendingInvitations         []PendingInvitation         `json:"pending_invitations,omitempty"`
	GitHubApps                 []string                    `json:"github_apps,omitempty"`
	CodeSecurityConfigurations []CodeSecurityConfiguration `json:"code_security_configurations,omitempty"`
	RepositoryRulesets         []Ruleset                   `json:"repository_rulesets,omitempty"`

	// Fine-grained personal access tokens (requires org owner)
	PersonalAccessTokens      []FineGrainedPAT `json:"personal_access_tokens,omitempty"`
	PersonalAccessTokensCount *int             `json:"personal_access_tokens_count,omitempty"`
}

// OrgActionsPermissions represents organization-wide GitHub Actions permissions.
type OrgActionsPermissions struct {
	EnabledRepositories *string `json:"enabled_repositories,omitempty"`
	AllowedActions      *string `json:"allowed_actions,omitempty"`
}

// RepoControls represents repository-level security and configuration settings.
type RepoControls struct {
	// Metadata (sorted first in JSON)
	CollectedAt    time.Time           `json:"collected_at"`
	Version        string              `json:"version"`
	GitCommit      string              `json:"git_commit"`
	Repository     string              `json:"repository"`
	Organization   string              `json:"organization"`
	CollectionMeta *CollectionMetadata `json:"_collection_metadata,omitempty"`

	// Security features
	SecretScanning                *bool   `json:"secret_scanning,omitempty"`
	PushProtection                *bool   `json:"push_protection,omitempty"`
	SecretScanningValidityChecks  *bool   `json:"secret_scanning_validity_checks,omitempty"`
	DependabotAlertsEnabled       *bool   `json:"dependabot_alerts_enabled,omitempty"`
	AdvancedSecurity              *bool   `json:"advanced_security,omitempty"`
	WebCommitSignoffRequired      *bool   `json:"web_commit_signoff_required,omitempty"`
	PrivateVulnerabilityReporting *bool   `json:"private_vulnerability_reporting,omitempty"`
	CodeSecurityConfiguration     *string `json:"code_security_configuration,omitempty"`

	// Access control
	DeployKeysCount           *int                   `json:"deploy_keys_count,omitempty"`
	OutsideCollaboratorsCount *int                   `json:"outside_collaborators_count,omitempty"`
	OutsideCollaborators      []ExternalCollaborator `json:"outside_collaborators,omitempty"`
	PendingInvitations        []PendingInvitation    `json:"pending_invitations,omitempty"`
	DirectCollaboratorsCount  *int                   `json:"direct_collaborators_count,omitempty"`
	TeamPermissions           []TeamPermission       `json:"team_permissions,omitempty"`
	HasCodeowners             *bool                  `json:"has_codeowners,omitempty"`

	// GitHub Actions security
	DefaultWorkflowPermissions *WorkflowPermissions       `json:"default_workflow_permissions,omitempty"`
	ActionsPermissions         *ActionsPermissions        `json:"actions_permissions,omitempty"`
	ForkPRWorkflowPermissions  *ForkPRWorkflowPermissions `json:"fork_pr_workflow_permissions,omitempty"`
	ArtifactRetention          *ArtifactRetention         `json:"artifact_retention,omitempty"`

	// Branch protection
	Rulesets         []Ruleset         `json:"rulesets,omitempty"`
	BranchProtection *BranchProtection `json:"branch_protection,omitempty"`

	// Deployment environments
	Environments []Environment `json:"environments,omitempty"`

	// Repository configuration
	Private       bool   `json:"private"`
	Visibility    string `json:"visibility"`
	Archived      bool   `json:"archived"`
	Disabled      bool   `json:"disabled"`
	Fork          bool   `json:"fork"`
	Template      bool   `json:"template"`
	DefaultBranch string `json:"default_branch"`

	// Security alerts
	SecretScanningAlerts *AlertCount             `json:"secret_scanning_alerts,omitempty"`
	DependabotAlerts     *DependabotAlertCount   `json:"dependabot_alerts,omitempty"`
	CodeScanningAlerts   *CodeScanningAlertCount `json:"code_scanning_alerts,omitempty"`
}

// WorkflowPermissions represents default workflow permissions.
type WorkflowPermissions struct {
	Permissions                  string `json:"permissions"`
	CanApprovePullRequestReviews bool   `json:"can_approve_pull_request_reviews"`
}

// ActionsPermissions represents which actions are allowed to run.
type ActionsPermissions struct {
	Enabled            *bool   `json:"enabled,omitempty"`
	AllowedActions     *string `json:"allowed_actions,omitempty"`
	SHAPinningRequired *bool   `json:"sha_pinning_required,omitempty"`
}

// ForkPRWorkflowPermissions represents fork PR workflow security settings.
type ForkPRWorkflowPermissions struct {
	RunWorkflowsFromForkPullRequests  *bool `json:"run_workflows_from_fork_pull_requests,omitempty"`
	SendWriteTokensToWorkflows        *bool `json:"send_write_tokens_to_workflows,omitempty"`
	SendSecretsAndVariables           *bool `json:"send_secrets_and_variables,omitempty"`
	RequireApprovalForForkPRWorkflows *bool `json:"require_approval_for_fork_pr_workflows,omitempty"`
}

// ArtifactRetention represents artifact retention settings.
type ArtifactRetention struct {
	RetentionDays *int `json:"retention_days,omitempty"`
}

// TeamPermission represents a team's permission level on a repository.
type TeamPermission struct {
	Name       string `json:"name"`
	Permission string `json:"permission"`
}

// Ruleset represents a repository or organization ruleset with detailed rules.
type Ruleset struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Enforcement string   `json:"enforcement"`          // active, disabled, evaluate
	Target      string   `json:"target"`               // branch, tag, push
	Source      string   `json:"source"`               // Organization or Repository
	RuleTypes   []string `json:"rule_types,omitempty"` // creation, update, deletion, required_linear_history, etc.

	// Rule details (populated based on rule types)
	BranchNamePatterns           []string `json:"branch_name_patterns,omitempty"`
	TagNamePatterns              []string `json:"tag_name_patterns,omitempty"`
	RequiredApprovingReviewCount *int     `json:"required_approving_review_count,omitempty"`
	RequiredStatusChecks         []string `json:"required_status_checks,omitempty"`
	RequiredWorkflows            []string `json:"required_workflows,omitempty"`
}

// BranchProtection represents legacy branch protection rules.
type BranchProtection struct {
	RequiredApprovingReviewCount *int  `json:"required_approving_review_count,omitempty"`
	DismissStaleReviews          *bool `json:"dismiss_stale_reviews,omitempty"`
	RequireCodeOwnerReviews      *bool `json:"require_code_owner_reviews,omitempty"`
	EnforceAdmins                *bool `json:"enforce_admins,omitempty"`
	RequireLinearHistory         *bool `json:"require_linear_history,omitempty"`
	AllowForcePushes             *bool `json:"allow_force_pushes,omitempty"`
	AllowDeletions               *bool `json:"allow_deletions,omitempty"`
	RequiredStatusChecksCount    *int  `json:"required_status_checks_count,omitempty"`
}

// AlertCount represents alert counts.
type AlertCount struct {
	Open int `json:"open"`
}

// DependabotAlertCount represents Dependabot alert counts by severity.
type DependabotAlertCount struct {
	Open     int                      `json:"open"`
	Severity *DependabotAlertSeverity `json:"severity,omitempty"`
}

// DependabotAlertSeverity represents counts by severity level.
type DependabotAlertSeverity struct {
	Critical *int `json:"critical,omitempty"`
	High     *int `json:"high,omitempty"`
	Medium   *int `json:"medium,omitempty"`
	Low      *int `json:"low,omitempty"`
}

// CodeScanningAlertCount represents code scanning alert counts by severity.
type CodeScanningAlertCount struct {
	Open     int                        `json:"open"`
	Severity *CodeScanningAlertSeverity `json:"severity,omitempty"`
}

// CodeScanningAlertSeverity represents counts by security severity level.
type CodeScanningAlertSeverity struct {
	Critical *int `json:"critical,omitempty"`
	High     *int `json:"high,omitempty"`
	Medium   *int `json:"medium,omitempty"`
	Low      *int `json:"low,omitempty"`
	Warning  *int `json:"warning,omitempty"`
	Note     *int `json:"note,omitempty"`
}

// ExternalCollaborator represents an outside collaborator on a repo or org.
// Permission is only populated at repo level (org-level collaborators have per-repo permissions).
type ExternalCollaborator struct {
	Login            string `json:"login"`
	Permission       string `json:"permission,omitempty"`
	TwoFactorEnabled *bool  `json:"two_factor_enabled,omitempty"`
}

// PendingInvitation represents a pending invitation to a repo or org.
type PendingInvitation struct {
	Login     string `json:"login,omitempty"`
	Email     string `json:"email,omitempty"`
	Role      string `json:"role"`
	CreatedAt string `json:"created_at"`
	Inviter   string `json:"inviter,omitempty"`
}

// CodeSecurityConfiguration represents a GitHub code security configuration.
type CodeSecurityConfiguration struct {
	Name                          string  `json:"name"`
	Description                   string  `json:"description,omitempty"`
	TargetType                    string  `json:"target_type"`               // all, none, selected
	SecretScanning                *string `json:"secret_scanning,omitempty"` // enabled, disabled, not_set
	SecretScanningPushProtection  *string `json:"secret_scanning_push_protection,omitempty"`
	DependabotAlerts              *string `json:"dependabot_alerts,omitempty"`
	DependabotSecurityUpdates     *string `json:"dependabot_security_updates,omitempty"`
	CodeScanningDefaultSetup      *string `json:"code_scanning_default_setup,omitempty"`
	PrivateVulnerabilityReporting *string `json:"private_vulnerability_reporting,omitempty"`
	EnforcementStatus             string  `json:"enforcement_status"` // active, enforced, disabled
}

// Environment represents a deployment environment with protection rules.
type Environment struct {
	Name                   string  `json:"name"`
	ProtectionRulesCount   int     `json:"protection_rules_count"`
	RequiredReviewersCount int     `json:"required_reviewers_count"`
	WaitTimer              int     `json:"wait_timer"`                         // minutes
	DeploymentBranchPolicy *string `json:"deployment_branch_policy,omitempty"` // protected_branches, custom, all
	PreventSelfReview      *bool   `json:"prevent_self_review,omitempty"`
	CustomBranchPolicies   *bool   `json:"custom_branch_policies,omitempty"`
}

// FineGrainedPAT represents a fine-grained personal access token approved for the org.
type FineGrainedPAT struct {
	ID                  int64                      `json:"id"`
	TokenName           string                     `json:"token_name"`
	Owner               string                     `json:"owner"`
	RepositorySelection string                     `json:"repository_selection"` // none, all, subset
	TokenExpired        bool                       `json:"token_expired"`
	TokenExpiresAt      string                     `json:"token_expires_at,omitempty"`
	TokenLastUsedAt     string                     `json:"token_last_used_at,omitempty"`
	AccessGrantedAt     string                     `json:"access_granted_at,omitempty"`
	Permissions         *FineGrainedPATPermissions `json:"permissions,omitempty"`
}

// FineGrainedPATPermissions represents the permission scopes of a fine-grained PAT.
type FineGrainedPATPermissions struct {
	Org   map[string]string `json:"organization,omitempty"`
	Repo  map[string]string `json:"repository,omitempty"`
	Other map[string]string `json:"other,omitempty"`
}
