package policy

import (
	"fmt"
	"slices"

	"github.com/chainguard-sandbox/ghcompliance/internal/collector"
	"github.com/chainguard-sandbox/ghcompliance/pkg/compliance"
)

// EvaluationResult represents the result of evaluating a single policy rule against a control.
type EvaluationResult struct {
	ControlID           string              `json:"control_id"`            // GitHub setting being checked (e.g., "secret_scanning")
	AssociatedPolicyIDs []string            `json:"associated_policy_ids"` // Policy rule IDs that reference this control
	Severity            compliance.Severity `json:"-"`                     // Internal use only
	SeverityLevel       string              `json:"severity_level"`        // "critical", "high", "medium", "low", "info"
	SeverityNumeric     int                 `json:"severity_numeric"`      // 0-4 for sorting
	Passed              bool                `json:"passed"`
	Expected            any                 `json:"expected,omitempty"`
	Actual              any                 `json:"actual,omitempty"`
	Location            compliance.Location `json:"location"`
	PolicySource        string              `json:"policy_source"` // "org-default" or "repo-override"
}

// Evaluator evaluates controls against policies.
type Evaluator struct {
	policy *CompliancePolicy
}

// NewEvaluator creates a new policy evaluator.
func NewEvaluator(policy *CompliancePolicy) *Evaluator {
	return &Evaluator{policy: policy}
}

// EvaluateOrg evaluates organization-level controls against policy.
func (e *Evaluator) EvaluateOrg(controls *collector.OrgControls) []EvaluationResult {
	if e.policy.Spec.Organization == nil {
		return nil
	}

	var results []EvaluationResult
	orgPolicy := e.policy.Spec.Organization
	loc := compliance.Location{Organization: controls.Organization}

	// Two factor required
	if orgPolicy.TwoFactorRequired != nil {
		result := EvaluationResult{
			ControlID:           "two_factor_required",
			AssociatedPolicyIDs: []string{"org.two_factor_required"},
			Severity:            orgPolicy.TwoFactorRequired.Severity,
			SeverityLevel:       orgPolicy.TwoFactorRequired.Severity.String(),
			SeverityNumeric:     int(orgPolicy.TwoFactorRequired.Severity),
			Location:            loc,
			PolicySource:        "org-default",
		}

		if controls.TwoFactorRequired != orgPolicy.TwoFactorRequired.Required {
			result.Passed = false
			result.Expected = orgPolicy.TwoFactorRequired.Required
			result.Actual = controls.TwoFactorRequired
		} else {
			result.Passed = true
		}

		results = append(results, result)
	}

	// Default member permission
	if orgPolicy.DefaultMemberPermission != nil {
		result := EvaluationResult{
			ControlID:           "default_member_permission",
			AssociatedPolicyIDs: []string{"org.default_member_permission"},
			Severity:            orgPolicy.DefaultMemberPermission.Severity,
			SeverityLevel:       orgPolicy.DefaultMemberPermission.Severity.String(),
			SeverityNumeric:     int(orgPolicy.DefaultMemberPermission.Severity),
			Location:            loc,
			PolicySource:        "org-default",
		}

		if !slices.Contains(orgPolicy.DefaultMemberPermission.AllowedValues, controls.DefaultMemberPermission) {
			result.Passed = false
			result.Expected = orgPolicy.DefaultMemberPermission.AllowedValues
			result.Actual = controls.DefaultMemberPermission
		} else {
			result.Passed = true
		}

		results = append(results, result)
	}

	// Security manager teams
	if orgPolicy.SecurityManagerTeams != nil {
		result := EvaluationResult{
			ControlID:           "security_manager_teams",
			AssociatedPolicyIDs: []string{"org.security_manager_teams"},
			Severity:            orgPolicy.SecurityManagerTeams.Severity,
			SeverityLevel:       orgPolicy.SecurityManagerTeams.Severity.String(),
			SeverityNumeric:     int(orgPolicy.SecurityManagerTeams.Severity),
			Location:            loc,
			PolicySource:        "org-default",
		}

		teamCount := len(controls.SecurityManagerTeams)
		if teamCount < orgPolicy.SecurityManagerTeams.MinCount {
			result.Passed = false
			result.Expected = orgPolicy.SecurityManagerTeams.MinCount
			result.Actual = teamCount
		} else {
			result.Passed = true
		}

		results = append(results, result)
	}

	// Secret scanning enabled for new repos
	if orgPolicy.SecretScanningEnabledForNewRepos != nil {
		result := evaluateBoolControl(
			"secret_scanning_enabled_for_new_repos",
			[]string{"org.secret_scanning_enabled_for_new_repos"},
			controls.SecretScanningEnabledForNewRepos,
			orgPolicy.SecretScanningEnabledForNewRepos,
			loc,
		)
		results = append(results, result)
	}

	// Push protection for new repos
	if orgPolicy.SecretScanningPushProtectionEnabledForNewRepos != nil {
		result := evaluateBoolControl(
			"secret_scanning_push_protection_enabled_for_new_repos",
			[]string{"org.secret_scanning_push_protection_enabled_for_new_repos"},
			controls.SecretScanningPushProtectionEnabledForNewRepos,
			orgPolicy.SecretScanningPushProtectionEnabledForNewRepos,
			loc,
		)
		results = append(results, result)
	}

	return results
}

// EvaluateRepo evaluates repository-level controls against policy.
func (e *Evaluator) EvaluateRepo(controls *collector.RepoControls, repoPolicy *RepoPolicy) []EvaluationResult {
	if repoPolicy == nil {
		return nil
	}

	var results []EvaluationResult
	loc := compliance.Location{
		Organization: controls.Organization,
		Repository:   controls.Repository,
	}

	// Secret scanning
	if repoPolicy.SecretScanning != nil {
		if !MatchesException(controls.Repository, repoPolicy.SecretScanning.Exceptions) {
			result := evaluateBoolPtrControl(
				"secret_scanning",
				[]string{"repo.secret_scanning"},
				controls.SecretScanning,
				repoPolicy.SecretScanning,
				loc,
			)
			results = append(results, result)
		}
	}

	// Push protection
	if repoPolicy.PushProtection != nil {
		if !MatchesException(controls.Repository, repoPolicy.PushProtection.Exceptions) {
			result := evaluateBoolPtrControl(
				"push_protection",
				[]string{"repo.push_protection"},
				controls.PushProtection,
				repoPolicy.PushProtection,
				loc,
			)
			results = append(results, result)
		}
	}

	// Default workflow permissions
	if repoPolicy.DefaultWorkflowPermissions != nil && controls.DefaultWorkflowPermissions != nil {
		if !MatchesException(controls.Repository, repoPolicy.DefaultWorkflowPermissions.Exceptions) {
			result := EvaluationResult{
				ControlID:           "default_workflow_permissions",
				AssociatedPolicyIDs: []string{"repo.default_workflow_permissions"},
				Severity:            repoPolicy.DefaultWorkflowPermissions.Severity,
				SeverityLevel:       repoPolicy.DefaultWorkflowPermissions.Severity.String(),
				SeverityNumeric:     int(repoPolicy.DefaultWorkflowPermissions.Severity),
				Location:            loc,
				PolicySource:        "repo-policy",
			}

			actualPerm := controls.DefaultWorkflowPermissions.Permissions

			if !slices.Contains(repoPolicy.DefaultWorkflowPermissions.AllowedValues, actualPerm) {
				result.Passed = false
				result.Expected = repoPolicy.DefaultWorkflowPermissions.AllowedValues
				result.Actual = actualPerm
			} else {
				result.Passed = true
			}

			results = append(results, result)
		}
	}

	// Fork PR workflow permissions
	if repoPolicy.ForkPRWorkflowPermissions != nil && controls.ForkPRWorkflowPermissions != nil {
		// Require approval for fork PR workflows
		if repoPolicy.ForkPRWorkflowPermissions.RequireApprovalForForkPRWorkflows != nil {
			result := evaluateForkPRBoolControl(
				"fork_pr_require_approval",
				[]string{"repo.fork_pr_workflow_permissions.require_approval"},
				controls.ForkPRWorkflowPermissions.RequireApprovalForForkPRWorkflows,
				repoPolicy.ForkPRWorkflowPermissions.RequireApprovalForForkPRWorkflows,
				loc,
			)
			results = append(results, result)
		}

		// Send write tokens
		if repoPolicy.ForkPRWorkflowPermissions.SendWriteTokensToWorkflows != nil {
			result := evaluateForkPRBoolControl(
				"fork_pr_send_write_tokens",
				[]string{"repo.fork_pr_workflow_permissions.send_write_tokens"},
				controls.ForkPRWorkflowPermissions.SendWriteTokensToWorkflows,
				repoPolicy.ForkPRWorkflowPermissions.SendWriteTokensToWorkflows,
				loc,
			)
			results = append(results, result)
		}

		// Send secrets and variables
		if repoPolicy.ForkPRWorkflowPermissions.SendSecretsAndVariables != nil {
			result := evaluateForkPRBoolControl(
				"fork_pr_send_secrets",
				[]string{"repo.fork_pr_workflow_permissions.send_secrets_and_variables"},
				controls.ForkPRWorkflowPermissions.SendSecretsAndVariables,
				repoPolicy.ForkPRWorkflowPermissions.SendSecretsAndVariables,
				loc,
			)
			results = append(results, result)
		}
	}

	// SHA pinning required
	if repoPolicy.SHAPinningRequired != nil && controls.ActionsPermissions != nil {
		if !MatchesException(controls.Repository, repoPolicy.SHAPinningRequired.Exceptions) {
			result := evaluateBoolPtrControl(
				"sha_pinning_required",
				[]string{"repo.sha_pinning_required"},
				controls.ActionsPermissions.SHAPinningRequired,
				repoPolicy.SHAPinningRequired,
				loc,
			)
			results = append(results, result)
		}
	}

	// CODEOWNERS
	if repoPolicy.HasCodeowners != nil {
		if !MatchesException(controls.Repository, repoPolicy.HasCodeowners.Exceptions) {
			result := evaluateBoolPtrControl(
				"has_codeowners",
				[]string{"repo.has_codeowners"},
				controls.HasCodeowners,
				repoPolicy.HasCodeowners,
				loc,
			)
			results = append(results, result)
		}
	}

	// Rulesets count
	if repoPolicy.Rulesets != nil {
		if !MatchesException(controls.Repository, repoPolicy.Rulesets.Exceptions) {
			result := EvaluationResult{
				ControlID:           "rulesets",
				AssociatedPolicyIDs: []string{"repo.rulesets"},
				Severity:            repoPolicy.Rulesets.Severity,
				SeverityLevel:       repoPolicy.Rulesets.Severity.String(),
				SeverityNumeric:     int(repoPolicy.Rulesets.Severity),
				Location:            loc,
				PolicySource:        "repo-policy",
			}

			rulesetCount := len(controls.Rulesets)
			if rulesetCount < repoPolicy.Rulesets.MinCount {
				result.Passed = false
				result.Expected = repoPolicy.Rulesets.MinCount
				result.Actual = rulesetCount
			} else {
				result.Passed = true
			}

			results = append(results, result)
		}
	}

	// Alert thresholds
	if repoPolicy.Alerts != nil {
		// Secret scanning alerts
		if repoPolicy.Alerts.SecretScanning != nil && controls.SecretScanningAlerts != nil {
			result := EvaluationResult{
				ControlID:           "secret_scanning_alerts",
				AssociatedPolicyIDs: []string{"repo.alerts.secret_scanning"},
				Severity:            repoPolicy.Alerts.SecretScanning.Severity,
				SeverityLevel:       repoPolicy.Alerts.SecretScanning.Severity.String(),
				SeverityNumeric:     int(repoPolicy.Alerts.SecretScanning.Severity),
				Location:            loc,
				PolicySource:        "repo-policy",
			}

			openCount := controls.SecretScanningAlerts.Open
			maxAllowed := repoPolicy.Alerts.SecretScanning.MaxOpen

			if openCount > maxAllowed {
				result.Passed = false
				result.Expected = fmt.Sprintf("≤ %d", maxAllowed)
				result.Actual = openCount
			} else {
				result.Passed = true
			}

			results = append(results, result)
		}

		// Dependabot alerts
		if repoPolicy.Alerts.Dependabot != nil && controls.DependabotAlerts != nil {
			results = append(results, evaluateDependabotAlerts(controls, repoPolicy.Alerts.Dependabot, loc)...)
		}
	}

	return results
}

// evaluateBoolControl evaluates a boolean control (non-pointer).
func evaluateBoolControl(controlID string, policyIDs []string, actual bool, rule *BoolRule, loc compliance.Location) EvaluationResult {
	result := EvaluationResult{
		ControlID:           controlID,
		AssociatedPolicyIDs: policyIDs,
		Severity:            rule.Severity,
		SeverityLevel:       rule.Severity.String(),
		SeverityNumeric:     int(rule.Severity),
		Location:            loc,
		PolicySource:        "org-default",
	}

	if actual != rule.Required {
		result.Passed = false
		result.Expected = rule.Required
		result.Actual = actual
	} else {
		result.Passed = true
	}

	return result
}

// evaluateBoolPtrControl evaluates a boolean pointer control.
func evaluateBoolPtrControl(controlID string, policyIDs []string, actual *bool, rule *BoolRule, loc compliance.Location) EvaluationResult {
	result := EvaluationResult{
		ControlID:           controlID,
		AssociatedPolicyIDs: policyIDs,
		Severity:            rule.Severity,
		SeverityLevel:       rule.Severity.String(),
		SeverityNumeric:     int(rule.Severity),
		Location:            loc,
		PolicySource:        "repo-policy",
	}

	//nolint:gocritic // ifElseChain: switch doesn't improve readability for nil checks
	if actual == nil {
		result.Passed = false
		result.Severity = compliance.SeverityInfo
		result.SeverityLevel = compliance.SeverityInfo.String()
		result.SeverityNumeric = int(compliance.SeverityInfo)
	} else if *actual != rule.Required {
		result.Passed = false
		result.Expected = rule.Required
		result.Actual = *actual
	} else {
		result.Passed = true
	}

	return result
}

// evaluateForkPRBoolControl evaluates fork PR workflow boolean control.
func evaluateForkPRBoolControl(controlID string, policyIDs []string, actual *bool, rule *BoolRule, loc compliance.Location) EvaluationResult {
	result := EvaluationResult{
		ControlID:           controlID,
		AssociatedPolicyIDs: policyIDs,
		Severity:            rule.Severity,
		SeverityLevel:       rule.Severity.String(),
		SeverityNumeric:     int(rule.Severity),
		Location:            loc,
		PolicySource:        "repo-policy",
	}

	// Fork PR settings might not be available for public repos
	//nolint:gocritic // ifElseChain: switch doesn't improve readability for nil checks
	if actual == nil {
		result.Passed = false
		result.Severity = compliance.SeverityInfo
		result.SeverityLevel = compliance.SeverityInfo.String()
		result.SeverityNumeric = int(compliance.SeverityInfo)
	} else if *actual != rule.Required {
		result.Passed = false
		result.Expected = rule.Required
		result.Actual = *actual
	} else {
		result.Passed = true
	}

	return result
}

// evaluateDependabotAlerts evaluates Dependabot alert thresholds.
func evaluateDependabotAlerts(controls *collector.RepoControls, rule *DependabotAlertThreshold, loc compliance.Location) []EvaluationResult {
	var results []EvaluationResult

	if controls.DependabotAlerts.Severity == nil {
		return results
	}

	// Check critical alerts
	if rule.MaxOpenCritical >= 0 && controls.DependabotAlerts.Severity.Critical != nil {
		result := EvaluationResult{
			ControlID:           "dependabot_alerts_critical",
			AssociatedPolicyIDs: []string{"repo.alerts.dependabot.critical"},
			Severity:            rule.Severity,
			SeverityLevel:       rule.Severity.String(),
			SeverityNumeric:     int(rule.Severity),
			Location:            loc,
			PolicySource:        "repo-policy",
		}

		criticalCount := *controls.DependabotAlerts.Severity.Critical
		if criticalCount > rule.MaxOpenCritical {
			result.Passed = false
			result.Expected = fmt.Sprintf("≤ %d", rule.MaxOpenCritical)
			result.Actual = criticalCount
		} else {
			result.Passed = true
		}

		results = append(results, result)
	}

	// Check high alerts
	if rule.MaxOpenHigh >= 0 && controls.DependabotAlerts.Severity.High != nil {
		result := EvaluationResult{
			ControlID:           "dependabot_alerts_high",
			AssociatedPolicyIDs: []string{"repo.alerts.dependabot.high"},
			Severity:            rule.Severity,
			SeverityLevel:       rule.Severity.String(),
			SeverityNumeric:     int(rule.Severity),
			Location:            loc,
			PolicySource:        "repo-policy",
		}

		highCount := *controls.DependabotAlerts.Severity.High
		if highCount > rule.MaxOpenHigh {
			result.Passed = false
			result.Expected = fmt.Sprintf("≤ %d", rule.MaxOpenHigh)
			result.Actual = highCount
		} else {
			result.Passed = true
		}

		results = append(results, result)
	}

	return results
}
