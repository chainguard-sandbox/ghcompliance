package policy

import (
	"fmt"
	"slices"

	"github.com/chainguard-sandbox/ghcompliance/internal/collector"
	"github.com/chainguard-sandbox/ghcompliance/pkg/compliance"
)

// EvaluationResult represents the result of evaluating a single policy rule against a control.
//
// Outcome is the authoritative status. Pass / Fail / Unknown are distinct:
// Unknown means the control could not be observed and is not the same as Pass.
// Expected and Actual are populated only for Fail.
type EvaluationResult struct {
	ControlID           string              `json:"control_id"`            // GitHub setting being checked (e.g., "secret_scanning")
	AssociatedPolicyIDs []string            `json:"associated_policy_ids"` // Policy rule IDs that reference this control
	Severity            compliance.Severity `json:"-"`                     // Internal use only
	SeverityLevel       string              `json:"severity_level"`        // "critical", "high", "medium", "low", "info"
	SeverityNumeric     int                 `json:"severity_numeric"`      // 0-4 for sorting
	Outcome             compliance.Outcome  `json:"outcome"`               // "pass", "fail", or "unknown"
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
			result.Outcome = compliance.OutcomeFail
			result.Expected = orgPolicy.TwoFactorRequired.Required
			result.Actual = controls.TwoFactorRequired
		} else {
			result.Outcome = compliance.OutcomePass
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
			result.Outcome = compliance.OutcomeFail
			result.Expected = orgPolicy.DefaultMemberPermission.AllowedValues
			result.Actual = controls.DefaultMemberPermission
		} else {
			result.Outcome = compliance.OutcomePass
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
			result.Outcome = compliance.OutcomeFail
			result.Expected = orgPolicy.SecurityManagerTeams.MinCount
			result.Actual = teamCount
		} else {
			result.Outcome = compliance.OutcomePass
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
		if MatchesException(controls.Repository, repoPolicy.SecretScanning.Exceptions) {
			results = append(results, ruleResult("secret_scanning", []string{"repo.secret_scanning"},
				repoPolicy.SecretScanning.Severity, compliance.OutcomeSkipped, loc))
		} else {
			results = append(results, evaluateBoolPtrControl(
				"secret_scanning",
				[]string{"repo.secret_scanning"},
				controls.SecretScanning,
				repoPolicy.SecretScanning,
				loc,
			))
		}
	}

	// Push protection
	if repoPolicy.PushProtection != nil {
		if MatchesException(controls.Repository, repoPolicy.PushProtection.Exceptions) {
			results = append(results, ruleResult("push_protection", []string{"repo.push_protection"},
				repoPolicy.PushProtection.Severity, compliance.OutcomeSkipped, loc))
		} else {
			results = append(results, evaluateBoolPtrControl(
				"push_protection",
				[]string{"repo.push_protection"},
				controls.PushProtection,
				repoPolicy.PushProtection,
				loc,
			))
		}
	}

	// Default workflow permissions
	if repoPolicy.DefaultWorkflowPermissions != nil {
		switch {
		case MatchesException(controls.Repository, repoPolicy.DefaultWorkflowPermissions.Exceptions):
			results = append(results, ruleResult("default_workflow_permissions",
				[]string{"repo.default_workflow_permissions"},
				repoPolicy.DefaultWorkflowPermissions.Severity,
				compliance.OutcomeSkipped, loc))
		case controls.DefaultWorkflowPermissions == nil:
			results = append(results, ruleResult("default_workflow_permissions",
				[]string{"repo.default_workflow_permissions"},
				repoPolicy.DefaultWorkflowPermissions.Severity,
				compliance.OutcomeUnknown, loc))
		default:
			result := ruleResult("default_workflow_permissions",
				[]string{"repo.default_workflow_permissions"},
				repoPolicy.DefaultWorkflowPermissions.Severity,
				compliance.OutcomePass, loc)
			actualPerm := controls.DefaultWorkflowPermissions.Permissions
			if !slices.Contains(repoPolicy.DefaultWorkflowPermissions.AllowedValues, actualPerm) {
				result.Outcome = compliance.OutcomeFail
				result.Expected = repoPolicy.DefaultWorkflowPermissions.AllowedValues
				result.Actual = actualPerm
			}
			results = append(results, result)
		}
	}

	// Fork PR workflow permissions.
	// The parent object may be nil if the collector failed to fetch
	// it; emit Unknown for each declared sub-rule in that case so the
	// caller sees the policy was considered.
	if repoPolicy.ForkPRWorkflowPermissions != nil {
		forkRules := []struct {
			rule      *BoolRule
			controlID string
			policyID  string
			actual    *bool
		}{
			{repoPolicy.ForkPRWorkflowPermissions.RequireApprovalForForkPRWorkflows,
				"fork_pr_require_approval", "repo.fork_pr_workflow_permissions.require_approval", nil},
			{repoPolicy.ForkPRWorkflowPermissions.SendWriteTokensToWorkflows,
				"fork_pr_send_write_tokens", "repo.fork_pr_workflow_permissions.send_write_tokens", nil},
			{repoPolicy.ForkPRWorkflowPermissions.SendSecretsAndVariables,
				"fork_pr_send_secrets", "repo.fork_pr_workflow_permissions.send_secrets_and_variables", nil},
		}
		if controls.ForkPRWorkflowPermissions != nil {
			forkRules[0].actual = controls.ForkPRWorkflowPermissions.RequireApprovalForForkPRWorkflows
			forkRules[1].actual = controls.ForkPRWorkflowPermissions.SendWriteTokensToWorkflows
			forkRules[2].actual = controls.ForkPRWorkflowPermissions.SendSecretsAndVariables
		}
		for _, fr := range forkRules {
			if fr.rule == nil {
				continue
			}
			if controls.ForkPRWorkflowPermissions == nil {
				results = append(results, ruleResult(fr.controlID, []string{fr.policyID},
					fr.rule.Severity, compliance.OutcomeUnknown, loc))
				continue
			}
			results = append(results, evaluateForkPRBoolControl(
				fr.controlID, []string{fr.policyID}, fr.actual, fr.rule, loc))
		}
	}

	// SHA pinning required
	if repoPolicy.SHAPinningRequired != nil {
		switch {
		case MatchesException(controls.Repository, repoPolicy.SHAPinningRequired.Exceptions):
			results = append(results, ruleResult("sha_pinning_required",
				[]string{"repo.sha_pinning_required"},
				repoPolicy.SHAPinningRequired.Severity,
				compliance.OutcomeSkipped, loc))
		case controls.ActionsPermissions == nil:
			results = append(results, ruleResult("sha_pinning_required",
				[]string{"repo.sha_pinning_required"},
				repoPolicy.SHAPinningRequired.Severity,
				compliance.OutcomeUnknown, loc))
		default:
			results = append(results, evaluateBoolPtrControl(
				"sha_pinning_required",
				[]string{"repo.sha_pinning_required"},
				controls.ActionsPermissions.SHAPinningRequired,
				repoPolicy.SHAPinningRequired,
				loc,
			))
		}
	}

	// CODEOWNERS
	if repoPolicy.HasCodeowners != nil {
		if MatchesException(controls.Repository, repoPolicy.HasCodeowners.Exceptions) {
			results = append(results, ruleResult("has_codeowners",
				[]string{"repo.has_codeowners"},
				repoPolicy.HasCodeowners.Severity,
				compliance.OutcomeSkipped, loc))
		} else {
			results = append(results, evaluateBoolPtrControl(
				"has_codeowners",
				[]string{"repo.has_codeowners"},
				controls.HasCodeowners,
				repoPolicy.HasCodeowners,
				loc,
			))
		}
	}

	// Rulesets count
	if repoPolicy.Rulesets != nil {
		if MatchesException(controls.Repository, repoPolicy.Rulesets.Exceptions) {
			results = append(results, ruleResult("rulesets", []string{"repo.rulesets"},
				repoPolicy.Rulesets.Severity, compliance.OutcomeSkipped, loc))
		} else {
			result := ruleResult("rulesets", []string{"repo.rulesets"},
				repoPolicy.Rulesets.Severity, compliance.OutcomePass, loc)
			rulesetCount := len(controls.Rulesets)
			if rulesetCount < repoPolicy.Rulesets.MinCount {
				result.Outcome = compliance.OutcomeFail
				result.Expected = repoPolicy.Rulesets.MinCount
				result.Actual = rulesetCount
			}
			results = append(results, result)
		}
	}

	// Alert thresholds
	if repoPolicy.Alerts != nil {
		// Secret scanning alerts
		if repoPolicy.Alerts.SecretScanning != nil {
			if controls.SecretScanningAlerts == nil {
				results = append(results, ruleResult("secret_scanning_alerts",
					[]string{"repo.alerts.secret_scanning"},
					repoPolicy.Alerts.SecretScanning.Severity,
					compliance.OutcomeUnknown, loc))
			} else {
				result := ruleResult("secret_scanning_alerts",
					[]string{"repo.alerts.secret_scanning"},
					repoPolicy.Alerts.SecretScanning.Severity,
					compliance.OutcomePass, loc)
				openCount := controls.SecretScanningAlerts.Open
				maxAllowed := repoPolicy.Alerts.SecretScanning.MaxOpen
				if openCount > maxAllowed {
					result.Outcome = compliance.OutcomeFail
					result.Expected = fmt.Sprintf("≤ %d", maxAllowed)
					result.Actual = openCount
				}
				results = append(results, result)
			}
		}

		// Dependabot alerts
		if repoPolicy.Alerts.Dependabot != nil {
			if controls.DependabotAlerts == nil {
				// One Unknown result per declared Dependabot severity
				// gate; absence of the parent control means we have no
				// data for any of them.
				results = append(results, ruleResult("dependabot_alerts",
					[]string{"repo.alerts.dependabot"},
					repoPolicy.Alerts.Dependabot.Severity,
					compliance.OutcomeUnknown, loc))
			} else {
				results = append(results, evaluateDependabotAlerts(controls, repoPolicy.Alerts.Dependabot, loc)...)
			}
		}
	}

	return results
}

// ruleResult creates an EvaluationResult shell with severity fields
// populated. Outcome and Expected/Actual are set by the caller.
//
// See docs/spec/evaluator.md §2 for the universal invariants this helper
// enforces — particularly 2.1 (severity preservation), 2.5 (totality),
// and 2.6 (closed severity domain).
func ruleResult(controlID string, policyIDs []string, severity compliance.Severity, outcome compliance.Outcome, loc compliance.Location) EvaluationResult {
	return EvaluationResult{
		ControlID:           controlID,
		AssociatedPolicyIDs: policyIDs,
		Severity:            severity,
		SeverityLevel:       severity.String(),
		SeverityNumeric:     int(severity),
		Outcome:             outcome,
		Location:            loc,
		PolicySource:        "repo-policy",
	}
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
		result.Outcome = compliance.OutcomeFail
		result.Expected = rule.Required
		result.Actual = actual
	} else {
		result.Outcome = compliance.OutcomePass
	}

	return result
}

// evaluateBoolPtrControl evaluates a *bool control.
//
// nil actual means the control could not be observed (permission denied or
// feature unavailable) — Outcome is Unknown, and severity is preserved from
// the policy. We do not collapse Unknown into Fail or downgrade severity:
// an unobservable critical control is something an operator must triage,
// not a "none"-level SARIF entry that GitHub Code Scanning hides.
//
// See docs/spec/evaluator.md §2 for the universal properties enforced here.
func evaluateBoolPtrControl(controlID string, policyIDs []string, actual *bool, rule *BoolRule, loc compliance.Location) EvaluationResult {
	return evaluateOptionalBool(controlID, policyIDs, actual, rule, loc)
}

// evaluateForkPRBoolControl evaluates a fork-PR workflow *bool control.
// Identical semantics to evaluateBoolPtrControl; the wrapper exists to
// preserve the existing call sites until they migrate to a rule registry.
func evaluateForkPRBoolControl(controlID string, policyIDs []string, actual *bool, rule *BoolRule, loc compliance.Location) EvaluationResult {
	return evaluateOptionalBool(controlID, policyIDs, actual, rule, loc)
}

func evaluateOptionalBool(controlID string, policyIDs []string, actual *bool, rule *BoolRule, loc compliance.Location) EvaluationResult {
	result := EvaluationResult{
		ControlID:           controlID,
		AssociatedPolicyIDs: policyIDs,
		Severity:            rule.Severity,
		SeverityLevel:       rule.Severity.String(),
		SeverityNumeric:     int(rule.Severity),
		Location:            loc,
		PolicySource:        "repo-policy",
	}

	switch {
	case actual == nil:
		result.Outcome = compliance.OutcomeUnknown
	case *actual != rule.Required:
		result.Outcome = compliance.OutcomeFail
		result.Expected = rule.Required
		result.Actual = *actual
	default:
		result.Outcome = compliance.OutcomePass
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
			result.Outcome = compliance.OutcomeFail
			result.Expected = fmt.Sprintf("≤ %d", rule.MaxOpenCritical)
			result.Actual = criticalCount
		} else {
			result.Outcome = compliance.OutcomePass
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
			result.Outcome = compliance.OutcomeFail
			result.Expected = fmt.Sprintf("≤ %d", rule.MaxOpenHigh)
			result.Actual = highCount
		} else {
			result.Outcome = compliance.OutcomePass
		}

		results = append(results, result)
	}

	return results
}
