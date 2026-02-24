// Package policy provides types and functions for loading and validating compliance policies.
package policy

import (
	"fmt"
	"os"
	"regexp"

	"gopkg.in/yaml.v3"

	"github.com/chainguard-sandbox/ghcompliance/pkg/compliance"
)

const (
	// PolicyAPIVersion is the supported policy API version.
	PolicyAPIVersion = "github.com/chainguard-sandbox/ghcompliance/v1alpha1"

	// KindCompliancePolicy is the kind for org-level default policies.
	KindCompliancePolicy = "CompliancePolicy"

	// KindCompliancePolicyOverride is the kind for repo-level policy overrides.
	KindCompliancePolicyOverride = "CompliancePolicyOverride"
)

// CompliancePolicy represents the root policy document.
type CompliancePolicy struct {
	APIVersion string         `yaml:"apiVersion"`
	Kind       string         `yaml:"kind"`
	Metadata   PolicyMetadata `yaml:"metadata"`
	Spec       PolicySpec     `yaml:"spec"`
}

// PolicyMetadata contains metadata about the policy.
type PolicyMetadata struct {
	Name         string `yaml:"name"`
	Organization string `yaml:"organization"`
	Repository   string `yaml:"repository,omitempty"` // Only for repo overrides
}

// PolicySpec contains the actual policy rules.
type PolicySpec struct {
	Organization *OrgPolicy  `yaml:"organization,omitempty"`
	Repository   *RepoPolicy `yaml:"repository,omitempty"`
	Metadata     *struct {
		Version string `yaml:"version,omitempty"`
		Updated string `yaml:"updated,omitempty"`
		Owner   string `yaml:"owner,omitempty"`
	} `yaml:"metadata,omitempty"`
}

// OrgPolicy defines organization-level policy rules.
type OrgPolicy struct {
	TwoFactorRequired                              *BoolRule   `yaml:"two_factor_required,omitempty"`
	DefaultMemberPermission                        *StringRule `yaml:"default_member_permission,omitempty"`
	MemberCanCreateRepos                           *BoolRule   `yaml:"member_can_create_repos,omitempty"`
	MemberCanForkPrivateRepos                      *BoolRule   `yaml:"member_can_fork_private_repos,omitempty"`
	SecurityManagerTeams                           *CountRule  `yaml:"security_manager_teams,omitempty"`
	SecretScanningEnabledForNewRepos               *BoolRule   `yaml:"secret_scanning_enabled_for_new_repos,omitempty"`
	SecretScanningPushProtectionEnabledForNewRepos *BoolRule   `yaml:"secret_scanning_push_protection_enabled_for_new_repos,omitempty"`
	DependabotAlertsEnabledForNewRepos             *BoolRule   `yaml:"dependabot_alerts_enabled_for_new_repos,omitempty"`
	DependabotSecurityUpdatesEnabledForNewRepos    *BoolRule   `yaml:"dependabot_security_updates_enabled_for_new_repos,omitempty"`
	DependencyGraphEnabledForNewRepos              *BoolRule   `yaml:"dependency_graph_enabled_for_new_repos,omitempty"`
	AdvancedSecurityEnabledForNewRepos             *BoolRule   `yaml:"advanced_security_enabled_for_new_repos,omitempty"`
	WebCommitSignoffRequired                       *BoolRule   `yaml:"web_commit_signoff_required,omitempty"`
}

// RepoPolicy defines repository-level policy rules.
type RepoPolicy struct {
	SecretScanning             *BoolRule             `yaml:"secret_scanning,omitempty"`
	PushProtection             *BoolRule             `yaml:"push_protection,omitempty"`
	DependabotAlerts           *BoolRule             `yaml:"dependabot_alerts,omitempty"`
	AdvancedSecurity           *BoolRule             `yaml:"advanced_security,omitempty"`
	WebCommitSignoff           *BoolRule             `yaml:"web_commit_signoff,omitempty"`
	HasCodeowners              *BoolRule             `yaml:"has_codeowners,omitempty"`
	DefaultWorkflowPermissions *StringRule           `yaml:"default_workflow_permissions,omitempty"`
	SHAPinningRequired         *BoolRule             `yaml:"sha_pinning_required,omitempty"`
	ForkPRWorkflowPermissions  *ForkPRWorkflowRule   `yaml:"fork_pr_workflow_permissions,omitempty"`
	BranchProtection           *BranchProtectionRule `yaml:"branch_protection,omitempty"`
	Rulesets                   *CountRule            `yaml:"rulesets,omitempty"`
	Alerts                     *AlertsRule           `yaml:"alerts,omitempty"`
}

// BoolRule defines a boolean policy rule.
type BoolRule struct {
	Required             bool                `yaml:"required"`
	Severity             compliance.Severity `yaml:"-"` // Parsed from string
	SeverityStr          string              `yaml:"severity"`
	Message              string              `yaml:"message,omitempty"`
	Exceptions           []Exception         `yaml:"exceptions,omitempty"`
	ComplianceFrameworks map[string][]string `yaml:"compliance_frameworks,omitempty"`
}

// StringRule defines a string value policy rule.
type StringRule struct {
	AllowedValues        []string            `yaml:"allowed_values"`
	Severity             compliance.Severity `yaml:"-"`
	SeverityStr          string              `yaml:"severity"`
	Message              string              `yaml:"message,omitempty"`
	Exceptions           []Exception         `yaml:"exceptions,omitempty"`
	ComplianceFrameworks map[string][]string `yaml:"compliance_frameworks,omitempty"`
}

// CountRule defines a minimum count policy rule.
type CountRule struct {
	MinCount             int                 `yaml:"min_count"`
	Severity             compliance.Severity `yaml:"-"`
	SeverityStr          string              `yaml:"severity"`
	Message              string              `yaml:"message,omitempty"`
	Exceptions           []Exception         `yaml:"exceptions,omitempty"`
	ComplianceFrameworks map[string][]string `yaml:"compliance_frameworks,omitempty"`
}

// ForkPRWorkflowRule defines fork PR workflow permissions.
type ForkPRWorkflowRule struct {
	RequireApprovalForForkPRWorkflows *BoolRule `yaml:"require_approval_for_fork_pr_workflows,omitempty"`
	SendWriteTokensToWorkflows        *BoolRule `yaml:"send_write_tokens_to_workflows,omitempty"`
	SendSecretsAndVariables           *BoolRule `yaml:"send_secrets_and_variables,omitempty"`
}

// BranchProtectionRule defines branch protection requirements.
type BranchProtectionRule struct {
	RequiredApprovingReviewCount *CountRule `yaml:"required_approving_review_count,omitempty"`
	RequireCodeOwnerReviews      *BoolRule  `yaml:"require_code_owner_reviews,omitempty"`
	DismissStaleReviews          *BoolRule  `yaml:"dismiss_stale_reviews,omitempty"`
	EnforceAdmins                *BoolRule  `yaml:"enforce_admins,omitempty"`
	RequireLinearHistory         *BoolRule  `yaml:"require_linear_history,omitempty"`
	AllowForcePushes             *BoolRule  `yaml:"allow_force_pushes,omitempty"`
	AllowDeletions               *BoolRule  `yaml:"allow_deletions,omitempty"`
}

// AlertsRule defines alert thresholds.
type AlertsRule struct {
	SecretScanning *AlertThreshold           `yaml:"secret_scanning,omitempty"`
	Dependabot     *DependabotAlertThreshold `yaml:"dependabot,omitempty"`
}

// AlertThreshold defines maximum allowed open alerts.
type AlertThreshold struct {
	MaxOpen     int                 `yaml:"max_open"`
	Severity    compliance.Severity `yaml:"-"`
	SeverityStr string              `yaml:"severity"`
	Message     string              `yaml:"message,omitempty"`
}

// DependabotAlertThreshold defines maximum allowed Dependabot alerts by severity.
type DependabotAlertThreshold struct {
	MaxOpenCritical int                 `yaml:"max_open_critical,omitempty"`
	MaxOpenHigh     int                 `yaml:"max_open_high,omitempty"`
	MaxOpenMedium   int                 `yaml:"max_open_medium,omitempty"`
	MaxOpenLow      int                 `yaml:"max_open_low,omitempty"`
	Severity        compliance.Severity `yaml:"-"`
	SeverityStr     string              `yaml:"severity"`
	Message         string              `yaml:"message,omitempty"`
}

// Exception defines an exception to a policy rule.
type Exception struct {
	Pattern string `yaml:"pattern"` // Regex pattern for repo name
	Reason  string `yaml:"reason,omitempty"`
}

// LoadPolicy loads a policy from a YAML file.
func LoadPolicy(path string) (*CompliancePolicy, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: trusted policy file path from admin
	if err != nil {
		return nil, fmt.Errorf("failed to read policy file: %w", err)
	}

	var policy CompliancePolicy
	if err := yaml.Unmarshal(data, &policy); err != nil {
		return nil, fmt.Errorf("failed to parse policy YAML: %w", err)
	}

	// Parse severity strings
	if err := parseSeverities(&policy); err != nil {
		return nil, fmt.Errorf("failed to parse severities: %w", err)
	}

	// Validate policy
	if err := ValidatePolicy(&policy); err != nil {
		return nil, fmt.Errorf("policy validation failed: %w", err)
	}

	return &policy, nil
}

// parseSeverities converts severity strings to Severity enums.
func parseSeverities(policy *CompliancePolicy) error {
	// Parse org policy severities
	if policy.Spec.Organization != nil {
		if err := parseOrgPolicySeverities(policy.Spec.Organization); err != nil {
			return err
		}
	}

	// Parse repo policy severities
	if policy.Spec.Repository != nil {
		if err := parseRepoPolicySeverities(policy.Spec.Repository); err != nil {
			return err
		}
	}

	return nil
}

// parseOrgPolicySeverities parses organization policy severities.
func parseOrgPolicySeverities(org *OrgPolicy) error {
	if org.TwoFactorRequired != nil {
		org.TwoFactorRequired.Severity = compliance.ParseSeverity(org.TwoFactorRequired.SeverityStr)
	}
	if org.DefaultMemberPermission != nil {
		org.DefaultMemberPermission.Severity = compliance.ParseSeverity(org.DefaultMemberPermission.SeverityStr)
	}
	if org.MemberCanCreateRepos != nil {
		org.MemberCanCreateRepos.Severity = compliance.ParseSeverity(org.MemberCanCreateRepos.SeverityStr)
	}
	if org.MemberCanForkPrivateRepos != nil {
		org.MemberCanForkPrivateRepos.Severity = compliance.ParseSeverity(org.MemberCanForkPrivateRepos.SeverityStr)
	}
	if org.SecurityManagerTeams != nil {
		org.SecurityManagerTeams.Severity = compliance.ParseSeverity(org.SecurityManagerTeams.SeverityStr)
	}
	if org.SecretScanningEnabledForNewRepos != nil {
		org.SecretScanningEnabledForNewRepos.Severity = compliance.ParseSeverity(org.SecretScanningEnabledForNewRepos.SeverityStr)
	}
	if org.SecretScanningPushProtectionEnabledForNewRepos != nil {
		org.SecretScanningPushProtectionEnabledForNewRepos.Severity = compliance.ParseSeverity(org.SecretScanningPushProtectionEnabledForNewRepos.SeverityStr)
	}
	if org.DependabotAlertsEnabledForNewRepos != nil {
		org.DependabotAlertsEnabledForNewRepos.Severity = compliance.ParseSeverity(org.DependabotAlertsEnabledForNewRepos.SeverityStr)
	}
	if org.DependabotSecurityUpdatesEnabledForNewRepos != nil {
		org.DependabotSecurityUpdatesEnabledForNewRepos.Severity = compliance.ParseSeverity(org.DependabotSecurityUpdatesEnabledForNewRepos.SeverityStr)
	}
	if org.DependencyGraphEnabledForNewRepos != nil {
		org.DependencyGraphEnabledForNewRepos.Severity = compliance.ParseSeverity(org.DependencyGraphEnabledForNewRepos.SeverityStr)
	}
	if org.AdvancedSecurityEnabledForNewRepos != nil {
		org.AdvancedSecurityEnabledForNewRepos.Severity = compliance.ParseSeverity(org.AdvancedSecurityEnabledForNewRepos.SeverityStr)
	}
	if org.WebCommitSignoffRequired != nil {
		org.WebCommitSignoffRequired.Severity = compliance.ParseSeverity(org.WebCommitSignoffRequired.SeverityStr)
	}
	return nil
}

// parseRepoPolicySeverities parses repository policy severities.
func parseRepoPolicySeverities(repo *RepoPolicy) error {
	if repo.SecretScanning != nil {
		repo.SecretScanning.Severity = compliance.ParseSeverity(repo.SecretScanning.SeverityStr)
	}
	if repo.PushProtection != nil {
		repo.PushProtection.Severity = compliance.ParseSeverity(repo.PushProtection.SeverityStr)
	}
	if repo.DependabotAlerts != nil {
		repo.DependabotAlerts.Severity = compliance.ParseSeverity(repo.DependabotAlerts.SeverityStr)
	}
	if repo.AdvancedSecurity != nil {
		repo.AdvancedSecurity.Severity = compliance.ParseSeverity(repo.AdvancedSecurity.SeverityStr)
	}
	if repo.WebCommitSignoff != nil {
		repo.WebCommitSignoff.Severity = compliance.ParseSeverity(repo.WebCommitSignoff.SeverityStr)
	}
	if repo.HasCodeowners != nil {
		repo.HasCodeowners.Severity = compliance.ParseSeverity(repo.HasCodeowners.SeverityStr)
	}
	if repo.DefaultWorkflowPermissions != nil {
		repo.DefaultWorkflowPermissions.Severity = compliance.ParseSeverity(repo.DefaultWorkflowPermissions.SeverityStr)
	}
	if repo.SHAPinningRequired != nil {
		repo.SHAPinningRequired.Severity = compliance.ParseSeverity(repo.SHAPinningRequired.SeverityStr)
	}
	if repo.ForkPRWorkflowPermissions != nil {
		if repo.ForkPRWorkflowPermissions.RequireApprovalForForkPRWorkflows != nil {
			repo.ForkPRWorkflowPermissions.RequireApprovalForForkPRWorkflows.Severity = compliance.ParseSeverity(repo.ForkPRWorkflowPermissions.RequireApprovalForForkPRWorkflows.SeverityStr)
		}
		if repo.ForkPRWorkflowPermissions.SendWriteTokensToWorkflows != nil {
			repo.ForkPRWorkflowPermissions.SendWriteTokensToWorkflows.Severity = compliance.ParseSeverity(repo.ForkPRWorkflowPermissions.SendWriteTokensToWorkflows.SeverityStr)
		}
		if repo.ForkPRWorkflowPermissions.SendSecretsAndVariables != nil {
			repo.ForkPRWorkflowPermissions.SendSecretsAndVariables.Severity = compliance.ParseSeverity(repo.ForkPRWorkflowPermissions.SendSecretsAndVariables.SeverityStr)
		}
	}
	if repo.BranchProtection != nil {
		if repo.BranchProtection.RequiredApprovingReviewCount != nil {
			repo.BranchProtection.RequiredApprovingReviewCount.Severity = compliance.ParseSeverity(repo.BranchProtection.RequiredApprovingReviewCount.SeverityStr)
		}
		if repo.BranchProtection.RequireCodeOwnerReviews != nil {
			repo.BranchProtection.RequireCodeOwnerReviews.Severity = compliance.ParseSeverity(repo.BranchProtection.RequireCodeOwnerReviews.SeverityStr)
		}
		if repo.BranchProtection.DismissStaleReviews != nil {
			repo.BranchProtection.DismissStaleReviews.Severity = compliance.ParseSeverity(repo.BranchProtection.DismissStaleReviews.SeverityStr)
		}
		if repo.BranchProtection.EnforceAdmins != nil {
			repo.BranchProtection.EnforceAdmins.Severity = compliance.ParseSeverity(repo.BranchProtection.EnforceAdmins.SeverityStr)
		}
		if repo.BranchProtection.RequireLinearHistory != nil {
			repo.BranchProtection.RequireLinearHistory.Severity = compliance.ParseSeverity(repo.BranchProtection.RequireLinearHistory.SeverityStr)
		}
		if repo.BranchProtection.AllowForcePushes != nil {
			repo.BranchProtection.AllowForcePushes.Severity = compliance.ParseSeverity(repo.BranchProtection.AllowForcePushes.SeverityStr)
		}
		if repo.BranchProtection.AllowDeletions != nil {
			repo.BranchProtection.AllowDeletions.Severity = compliance.ParseSeverity(repo.BranchProtection.AllowDeletions.SeverityStr)
		}
	}
	if repo.Rulesets != nil {
		repo.Rulesets.Severity = compliance.ParseSeverity(repo.Rulesets.SeverityStr)
	}
	if repo.Alerts != nil {
		if repo.Alerts.SecretScanning != nil {
			repo.Alerts.SecretScanning.Severity = compliance.ParseSeverity(repo.Alerts.SecretScanning.SeverityStr)
		}
		if repo.Alerts.Dependabot != nil {
			repo.Alerts.Dependabot.Severity = compliance.ParseSeverity(repo.Alerts.Dependabot.SeverityStr)
		}
	}
	return nil
}

// ValidatePolicy validates a policy for correctness.
func ValidatePolicy(policy *CompliancePolicy) error {
	// Validate API version
	if policy.APIVersion != PolicyAPIVersion {
		return fmt.Errorf("unsupported apiVersion: %s (expected: %s)", policy.APIVersion, PolicyAPIVersion)
	}

	// Validate kind
	if policy.Kind != KindCompliancePolicy && policy.Kind != KindCompliancePolicyOverride {
		return fmt.Errorf("unsupported kind: %s (expected: %s or %s)", policy.Kind, KindCompliancePolicy, KindCompliancePolicyOverride)
	}

	// Validate metadata
	if policy.Metadata.Name == "" {
		return fmt.Errorf("metadata.name is required")
	}
	if policy.Metadata.Organization == "" && policy.Metadata.Repository == "" {
		return fmt.Errorf("either metadata.organization or metadata.repository is required")
	}

	// Validate exception patterns (regex)
	if policy.Spec.Repository != nil {
		if err := validateRepoExceptions(policy.Spec.Repository); err != nil {
			return err
		}
	}

	return nil
}

// validateRepoExceptions validates regex patterns in exceptions.
func validateRepoExceptions(repo *RepoPolicy) error {
	rules := []struct {
		name       string
		exceptions []Exception
	}{
		{"secret_scanning", getExceptions(repo.SecretScanning)},
		{"has_codeowners", getExceptions(repo.HasCodeowners)},
		// Add more as needed...
	}

	for _, rule := range rules {
		for _, exc := range rule.exceptions {
			if _, err := regexp.Compile(exc.Pattern); err != nil {
				return fmt.Errorf("invalid regex pattern in %s exception: %s: %w", rule.name, exc.Pattern, err)
			}
		}
	}

	return nil
}

// getExceptions extracts exceptions from a BoolRule.
func getExceptions(rule *BoolRule) []Exception {
	if rule == nil {
		return nil
	}
	return rule.Exceptions
}

// MatchesException checks if a repo name matches any exception pattern.
func MatchesException(repoName string, exceptions []Exception) bool {
	for _, exc := range exceptions {
		matched, err := regexp.MatchString(exc.Pattern, repoName)
		if err != nil {
			// Invalid regex should have been caught during validation
			continue
		}
		if matched {
			return true
		}
	}
	return false
}

// DefaultPolicy returns a sensible default compliance policy.
// This is used when no policy file is provided to the scan command.
func DefaultPolicy() *CompliancePolicy {
	return &CompliancePolicy{
		APIVersion: PolicyAPIVersion,
		Kind:       KindCompliancePolicy,
		Metadata: PolicyMetadata{
			Name: "default",
		},
		Spec: PolicySpec{
			Organization: &OrgPolicy{
				TwoFactorRequired: &BoolRule{
					Required: true,
					Severity: compliance.SeverityCritical,
				},
				DefaultMemberPermission: &StringRule{
					AllowedValues: []string{"read", "none"},
					Severity:      compliance.SeverityHigh,
				},
			},
			Repository: &RepoPolicy{
				SecretScanning: &BoolRule{
					Required: true,
					Severity: compliance.SeverityCritical,
				},
				PushProtection: &BoolRule{
					Required: true,
					Severity: compliance.SeverityHigh,
				},
				DefaultWorkflowPermissions: &StringRule{
					AllowedValues: []string{"read"},
					Severity:      compliance.SeverityHigh,
				},
				SHAPinningRequired: &BoolRule{
					Required: true,
					Severity: compliance.SeverityHigh,
				},
				ForkPRWorkflowPermissions: &ForkPRWorkflowRule{
					RequireApprovalForForkPRWorkflows: &BoolRule{
						Required: true,
						Severity: compliance.SeverityHigh,
					},
					SendWriteTokensToWorkflows: &BoolRule{
						Required: false,
						Severity: compliance.SeverityHigh,
					},
					SendSecretsAndVariables: &BoolRule{
						Required: false,
						Severity: compliance.SeverityCritical,
					},
				},
			},
		},
	}
}
