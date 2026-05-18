// Package policy provides types and functions for loading and validating compliance policies.
package policy

import (
	"bytes"
	"fmt"
	"os"
	"regexp"

	"gopkg.in/yaml.v3"

	"github.com/chainguard-sandbox/ghcompliance/pkg/compliance"
)

const (
	// PolicyAPIVersion is the supported policy API version.
	//
	// Kubernetes-style namespace identifier (compare `apps/v1`). The
	// string is a stable label, not a URL — no domain claim, nothing
	// to resolve, nothing to break on repo rename or fork. Bump to v1
	// when the schema stabilizes.
	//
	// The human-readable schema reference is a separate concern; see
	// docs/spec/ for current invariants and field documentation.
	PolicyAPIVersion = "ghcompliance/v1alpha1"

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
//
// Threshold fields are *int so that "field omitted in YAML" is
// distinguishable from "max_open_critical: 0" (which means strict —
// zero critical alerts permitted). A bare int defaulted-to-zero
// would silently enforce a zero-alert policy on every severity the
// operator forgot to set.
type DependabotAlertThreshold struct {
	MaxOpenCritical *int                `yaml:"max_open_critical,omitempty"`
	MaxOpenHigh     *int                `yaml:"max_open_high,omitempty"`
	MaxOpenMedium   *int                `yaml:"max_open_medium,omitempty"`
	MaxOpenLow      *int                `yaml:"max_open_low,omitempty"`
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
//
// The decoder runs in strict mode (KnownFields(true)). Unknown YAML
// keys produce a parse error rather than being silently dropped. This
// closes the cross-gauge consistency gap the panel review flagged:
// a typoed field name (`expected:` for `required:`, `min:` for
// `min_count:`, etc.) now fails loud at load time instead of parsing
// into a zero-value with subtly wrong semantics.
func LoadPolicy(path string) (*CompliancePolicy, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: trusted policy file path from admin
	if err != nil {
		return nil, fmt.Errorf("failed to read policy file: %w", err)
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var policy CompliancePolicy
	if err := dec.Decode(&policy); err != nil {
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

// parseRuleSeverity parses src into *dst, attributing failures to name.
// Returns nil if src parses cleanly; an error naming the rule otherwise.
// Callers MUST nil-check the surrounding rule pointer before calling.
func parseRuleSeverity(src string, dst *compliance.Severity, name string) error {
	sev, err := compliance.ParseSeverity(src)
	if err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	*dst = sev
	return nil
}

// parseOrgPolicySeverities parses organization policy severities.
// Unknown or empty severity strings cause LoadPolicy to fail loudly —
// see docs/spec/evaluator.md and the ParseSeverity docstring for why.
func parseOrgPolicySeverities(org *OrgPolicy) error {
	rules := []struct {
		rule *BoolRule
		name string
	}{
		{org.TwoFactorRequired, "org.two_factor_required"},
		{org.MemberCanCreateRepos, "org.member_can_create_repos"},
		{org.MemberCanForkPrivateRepos, "org.member_can_fork_private_repos"},
		{org.SecretScanningEnabledForNewRepos, "org.secret_scanning_enabled_for_new_repos"},
		{org.SecretScanningPushProtectionEnabledForNewRepos, "org.secret_scanning_push_protection_enabled_for_new_repos"},
		{org.DependabotAlertsEnabledForNewRepos, "org.dependabot_alerts_enabled_for_new_repos"},
		{org.DependabotSecurityUpdatesEnabledForNewRepos, "org.dependabot_security_updates_enabled_for_new_repos"},
		{org.DependencyGraphEnabledForNewRepos, "org.dependency_graph_enabled_for_new_repos"},
		{org.AdvancedSecurityEnabledForNewRepos, "org.advanced_security_enabled_for_new_repos"},
		{org.WebCommitSignoffRequired, "org.web_commit_signoff_required"},
	}
	for _, r := range rules {
		if r.rule == nil {
			continue
		}
		if err := parseRuleSeverity(r.rule.SeverityStr, &r.rule.Severity, r.name); err != nil {
			return err
		}
	}
	if org.DefaultMemberPermission != nil {
		if err := parseRuleSeverity(org.DefaultMemberPermission.SeverityStr, &org.DefaultMemberPermission.Severity, "org.default_member_permission"); err != nil {
			return err
		}
	}
	if org.SecurityManagerTeams != nil {
		if err := parseRuleSeverity(org.SecurityManagerTeams.SeverityStr, &org.SecurityManagerTeams.Severity, "org.security_manager_teams"); err != nil {
			return err
		}
	}
	return nil
}

// parseRepoPolicySeverities parses repository policy severities.
// Unknown or empty severity strings cause LoadPolicy to fail loudly —
// see docs/spec/evaluator.md and the ParseSeverity docstring for why.
func parseRepoPolicySeverities(repo *RepoPolicy) error {
	boolRules := []struct {
		rule *BoolRule
		name string
	}{
		{repo.SecretScanning, "repo.secret_scanning"},
		{repo.PushProtection, "repo.push_protection"},
		{repo.DependabotAlerts, "repo.dependabot_alerts"},
		{repo.AdvancedSecurity, "repo.advanced_security"},
		{repo.WebCommitSignoff, "repo.web_commit_signoff"},
		{repo.HasCodeowners, "repo.has_codeowners"},
		{repo.SHAPinningRequired, "repo.sha_pinning_required"},
	}
	for _, r := range boolRules {
		if r.rule == nil {
			continue
		}
		if err := parseRuleSeverity(r.rule.SeverityStr, &r.rule.Severity, r.name); err != nil {
			return err
		}
	}
	if repo.DefaultWorkflowPermissions != nil {
		if err := parseRuleSeverity(repo.DefaultWorkflowPermissions.SeverityStr, &repo.DefaultWorkflowPermissions.Severity, "repo.default_workflow_permissions"); err != nil {
			return err
		}
	}
	if repo.ForkPRWorkflowPermissions != nil {
		forkRules := []struct {
			rule *BoolRule
			name string
		}{
			{repo.ForkPRWorkflowPermissions.RequireApprovalForForkPRWorkflows, "repo.fork_pr_workflow_permissions.require_approval_for_fork_pr_workflows"},
			{repo.ForkPRWorkflowPermissions.SendWriteTokensToWorkflows, "repo.fork_pr_workflow_permissions.send_write_tokens_to_workflows"},
			{repo.ForkPRWorkflowPermissions.SendSecretsAndVariables, "repo.fork_pr_workflow_permissions.send_secrets_and_variables"},
		}
		for _, r := range forkRules {
			if r.rule == nil {
				continue
			}
			if err := parseRuleSeverity(r.rule.SeverityStr, &r.rule.Severity, r.name); err != nil {
				return err
			}
		}
	}
	if repo.BranchProtection != nil {
		bp := repo.BranchProtection
		if bp.RequiredApprovingReviewCount != nil {
			if err := parseRuleSeverity(bp.RequiredApprovingReviewCount.SeverityStr, &bp.RequiredApprovingReviewCount.Severity, "repo.branch_protection.required_approving_review_count"); err != nil {
				return err
			}
		}
		bpBoolRules := []struct {
			rule *BoolRule
			name string
		}{
			{bp.RequireCodeOwnerReviews, "repo.branch_protection.require_code_owner_reviews"},
			{bp.DismissStaleReviews, "repo.branch_protection.dismiss_stale_reviews"},
			{bp.EnforceAdmins, "repo.branch_protection.enforce_admins"},
			{bp.RequireLinearHistory, "repo.branch_protection.require_linear_history"},
			{bp.AllowForcePushes, "repo.branch_protection.allow_force_pushes"},
			{bp.AllowDeletions, "repo.branch_protection.allow_deletions"},
		}
		for _, r := range bpBoolRules {
			if r.rule == nil {
				continue
			}
			if err := parseRuleSeverity(r.rule.SeverityStr, &r.rule.Severity, r.name); err != nil {
				return err
			}
		}
	}
	if repo.Rulesets != nil {
		if err := parseRuleSeverity(repo.Rulesets.SeverityStr, &repo.Rulesets.Severity, "repo.rulesets"); err != nil {
			return err
		}
	}
	if repo.Alerts != nil {
		if repo.Alerts.SecretScanning != nil {
			if err := parseRuleSeverity(repo.Alerts.SecretScanning.SeverityStr, &repo.Alerts.SecretScanning.Severity, "repo.alerts.secret_scanning"); err != nil {
				return err
			}
		}
		if repo.Alerts.Dependabot != nil {
			if err := parseRuleSeverity(repo.Alerts.Dependabot.SeverityStr, &repo.Alerts.Dependabot.Severity, "repo.alerts.dependabot"); err != nil {
				return err
			}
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
					Message:  "Two-factor authentication must be enforced for all organization members",
				},
				DefaultMemberPermission: &StringRule{
					AllowedValues: []string{"read", "none"},
					Severity:      compliance.SeverityHigh,
					Message:       "Default member permission should be read-only or none",
				},
				SecurityManagerTeams: &CountRule{
					MinCount: 1,
					Severity: compliance.SeverityMedium,
					Message:  "At least one security manager team should be designated",
				},
			},
			Repository: &RepoPolicy{
				SecretScanning: &BoolRule{
					Required: true,
					Severity: compliance.SeverityCritical,
					Message:  "Secret scanning must be enabled to detect exposed credentials",
				},
				PushProtection: &BoolRule{
					Required: true,
					Severity: compliance.SeverityHigh,
					Message:  "Push protection must be enabled to prevent secrets from being committed",
				},
				DependabotAlerts: &BoolRule{
					Required: true,
					Severity: compliance.SeverityHigh,
					Message:  "Dependabot alerts must be enabled to track vulnerable dependencies",
				},
				DefaultWorkflowPermissions: &StringRule{
					AllowedValues: []string{"read"},
					Severity:      compliance.SeverityHigh,
					Message:       "Workflow token permissions should be read-only by default",
				},
				SHAPinningRequired: &BoolRule{
					Required: true,
					Severity: compliance.SeverityHigh,
					Message:  "GitHub Actions must use SHA-pinned actions to prevent substitution attacks",
				},
				Rulesets: &CountRule{
					MinCount: 1,
					Severity: compliance.SeverityMedium,
					Message:  "At least one ruleset should be configured for branch protection",
				},
				ForkPRWorkflowPermissions: &ForkPRWorkflowRule{
					RequireApprovalForForkPRWorkflows: &BoolRule{
						Required: true,
						Severity: compliance.SeverityHigh,
						Message:  "Workflows from fork PRs must require approval before running",
					},
					SendWriteTokensToWorkflows: &BoolRule{
						Required: false,
						Severity: compliance.SeverityHigh,
						Message:  "Fork PRs must not receive write tokens",
					},
					SendSecretsAndVariables: &BoolRule{
						Required: false,
						Severity: compliance.SeverityCritical,
						Message:  "Fork PRs must not receive secrets to prevent credential exposure",
					},
				},
			},
		},
	}
}
