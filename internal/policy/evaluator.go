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
//
// When the collector marked the scan as failed (base API call did not
// return data), every declared rule produces OutcomeUnknown rather
// than running against zero-valued controls. Otherwise a 403 on
// Organizations.Get would yield false OutcomeFail for any rule
// requiring true (TwoFactorRequired, the new-repo-default toggles,
// etc.) — silent false-positive findings from a failed scan.
func (e *Evaluator) EvaluateOrg(controls *collector.OrgControls) []EvaluationResult {
	if e.policy.Spec.Organization == nil {
		return nil
	}

	var results []EvaluationResult
	orgPolicy := e.policy.Spec.Organization
	loc := compliance.Location{Organization: controls.Organization}

	// Short-circuit on failed scan: emit Unknown per declared rule.
	// Severity is preserved from the policy — an unobservable critical
	// org control is still critical, just with kind:"review" in SARIF.
	if controls.CollectionMeta != nil && controls.CollectionMeta.ScanStatus == collector.ScanStatusFailed {
		return emitUnknownForOrg(orgPolicy, loc)
	}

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

	// Member-permission and remaining new-repo-defaults rules.
	// Concrete bool controls evaluate directly; *bool controls go through
	// evaluateBoolPtrControl so a nil observation produces OutcomeUnknown
	// rather than silently passing as false. Spec §2.5: every declared
	// org-policy rule emits exactly one result.
	if orgPolicy.MemberCanCreateRepos != nil {
		results = append(results, evaluateBoolControl(
			"member_can_create_repos",
			[]string{"org.member_can_create_repos"},
			controls.MemberCanCreateRepos,
			orgPolicy.MemberCanCreateRepos,
			loc,
		))
	}
	if orgPolicy.MemberCanForkPrivateRepos != nil {
		results = append(results, evaluateOrgBoolPtrControl(
			"member_can_fork_private_repos",
			[]string{"org.member_can_fork_private_repos"},
			controls.MemberCanForkPrivateRepos,
			orgPolicy.MemberCanForkPrivateRepos,
			loc,
		))
	}
	if orgPolicy.DependabotAlertsEnabledForNewRepos != nil {
		results = append(results, evaluateBoolControl(
			"dependabot_alerts_enabled_for_new_repos",
			[]string{"org.dependabot_alerts_enabled_for_new_repos"},
			controls.DependabotAlertsEnabledForNewRepos,
			orgPolicy.DependabotAlertsEnabledForNewRepos,
			loc,
		))
	}
	if orgPolicy.DependabotSecurityUpdatesEnabledForNewRepos != nil {
		results = append(results, evaluateBoolControl(
			"dependabot_security_updates_enabled_for_new_repos",
			[]string{"org.dependabot_security_updates_enabled_for_new_repos"},
			controls.DependabotSecurityUpdatesEnabledForNewRepos,
			orgPolicy.DependabotSecurityUpdatesEnabledForNewRepos,
			loc,
		))
	}
	if orgPolicy.DependencyGraphEnabledForNewRepos != nil {
		results = append(results, evaluateOrgBoolPtrControl(
			"dependency_graph_enabled_for_new_repos",
			[]string{"org.dependency_graph_enabled_for_new_repos"},
			controls.DependencyGraphEnabledForNewRepos,
			orgPolicy.DependencyGraphEnabledForNewRepos,
			loc,
		))
	}
	if orgPolicy.AdvancedSecurityEnabledForNewRepos != nil {
		results = append(results, evaluateOrgBoolPtrControl(
			"advanced_security_enabled_for_new_repos",
			[]string{"org.advanced_security_enabled_for_new_repos"},
			controls.AdvancedSecurityEnabledForNewRepos,
			orgPolicy.AdvancedSecurityEnabledForNewRepos,
			loc,
		))
	}
	if orgPolicy.WebCommitSignoffRequired != nil {
		results = append(results, evaluateOrgBoolPtrControl(
			"web_commit_signoff_required",
			[]string{"org.web_commit_signoff_required"},
			controls.WebCommitSignoffRequired,
			orgPolicy.WebCommitSignoffRequired,
			loc,
		))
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
			// Count only active rulesets — disabled or evaluate-mode rulesets
			// do not block changes and do not satisfy a change-control requirement.
			rulesetCount := 0
			for _, rs := range controls.Rulesets {
				if rs.Enforcement == "active" {
					rulesetCount++
				}
			}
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

		// Dependabot alerts — evaluateDependabotAlerts handles the
		// per-threshold Unknown case when controls.DependabotAlerts or
		// its Severity sub-struct are nil.
		if repoPolicy.Alerts.Dependabot != nil {
			results = append(results, evaluateDependabotAlerts(controls, repoPolicy.Alerts.Dependabot, loc)...)
		}
	}

	// Additional *BoolRule fields on RepoPolicy. Each declared rule
	// emits one result regardless of observation state, per §2.5.
	if repoPolicy.DependabotAlerts != nil {
		results = append(results, evaluateBoolPtrControl(
			"dependabot_alerts",
			[]string{"repo.dependabot_alerts"},
			controls.DependabotAlertsEnabled,
			repoPolicy.DependabotAlerts,
			loc,
		))
	}
	if repoPolicy.AdvancedSecurity != nil {
		results = append(results, evaluateBoolPtrControl(
			"advanced_security",
			[]string{"repo.advanced_security"},
			controls.AdvancedSecurity,
			repoPolicy.AdvancedSecurity,
			loc,
		))
	}
	if repoPolicy.WebCommitSignoff != nil {
		results = append(results, evaluateBoolPtrControl(
			"web_commit_signoff",
			[]string{"repo.web_commit_signoff"},
			controls.WebCommitSignoffRequired,
			repoPolicy.WebCommitSignoff,
			loc,
		))
	}

	// BranchProtection sub-rules. Same pattern as ForkPRWorkflowPermissions:
	// when the parent object is declared but controls.BranchProtection is
	// nil, emit Unknown for each declared sub-rule so totality holds.
	if repoPolicy.BranchProtection != nil {
		bp := repoPolicy.BranchProtection
		var observed *collector.BranchProtection
		if controls.BranchProtection != nil {
			observed = controls.BranchProtection
		}

		if bp.RequiredApprovingReviewCount != nil {
			result := ruleResult("branch_protection_required_approving_review_count",
				[]string{"repo.branch_protection.required_approving_review_count"},
				bp.RequiredApprovingReviewCount.Severity, compliance.OutcomeUnknown, loc)
			if observed != nil && observed.RequiredApprovingReviewCount != nil {
				count := *observed.RequiredApprovingReviewCount
				if count < bp.RequiredApprovingReviewCount.MinCount {
					result.Outcome = compliance.OutcomeFail
					result.Expected = bp.RequiredApprovingReviewCount.MinCount
					result.Actual = count
				} else {
					result.Outcome = compliance.OutcomePass
				}
			}
			results = append(results, result)
		}
		bpBoolRules := []struct {
			rule      *BoolRule
			controlID string
			policyID  string
			actual    *bool
		}{
			{bp.RequireCodeOwnerReviews, "branch_protection_require_code_owner_reviews",
				"repo.branch_protection.require_code_owner_reviews", nil},
			{bp.DismissStaleReviews, "branch_protection_dismiss_stale_reviews",
				"repo.branch_protection.dismiss_stale_reviews", nil},
			{bp.EnforceAdmins, "branch_protection_enforce_admins",
				"repo.branch_protection.enforce_admins", nil},
			{bp.RequireLinearHistory, "branch_protection_require_linear_history",
				"repo.branch_protection.require_linear_history", nil},
			{bp.AllowForcePushes, "branch_protection_allow_force_pushes",
				"repo.branch_protection.allow_force_pushes", nil},
			{bp.AllowDeletions, "branch_protection_allow_deletions",
				"repo.branch_protection.allow_deletions", nil},
		}
		if observed != nil {
			bpBoolRules[0].actual = observed.RequireCodeOwnerReviews
			bpBoolRules[1].actual = observed.DismissStaleReviews
			bpBoolRules[2].actual = observed.EnforceAdmins
			bpBoolRules[3].actual = observed.RequireLinearHistory
			bpBoolRules[4].actual = observed.AllowForcePushes
			bpBoolRules[5].actual = observed.AllowDeletions
		}
		for _, br := range bpBoolRules {
			if br.rule == nil {
				continue
			}
			results = append(results, evaluateBoolPtrControl(
				br.controlID, []string{br.policyID}, br.actual, br.rule, loc))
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

// emitUnknownForOrg produces one OutcomeUnknown result per declared
// OrgPolicy field, used when the collector reports ScanStatusFailed
// so no rule emits a false-positive Fail from zero-valued controls.
// PolicySource is "org-default" for every result.
//
// If a future contributor adds a field to OrgPolicy in policy.go,
// adding a branch here keeps the failed-scan path in sync. The
// totality property test would otherwise miss the new field on the
// failed-scan branch.
func emitUnknownForOrg(orgPolicy *OrgPolicy, loc compliance.Location) []EvaluationResult {
	var out []EvaluationResult
	add := func(rule interface{ severity() compliance.Severity }, controlID, policyID string) {
		out = append(out, EvaluationResult{
			ControlID:           controlID,
			AssociatedPolicyIDs: []string{policyID},
			Severity:            rule.severity(),
			SeverityLevel:       rule.severity().String(),
			SeverityNumeric:     int(rule.severity()),
			Outcome:             compliance.OutcomeUnknown,
			Location:            loc,
			PolicySource:        "org-default",
		})
	}
	// Anonymous adapter — every *Rule embeds a Severity field; expose
	// it through a unified interface for the helper.
	boolWrap := func(r *BoolRule) sevHolder { return sevHolder{r.Severity} }
	strWrap := func(r *StringRule) sevHolder { return sevHolder{r.Severity} }
	cntWrap := func(r *CountRule) sevHolder { return sevHolder{r.Severity} }

	if orgPolicy.TwoFactorRequired != nil {
		add(boolWrap(orgPolicy.TwoFactorRequired), "two_factor_required", "org.two_factor_required")
	}
	if orgPolicy.DefaultMemberPermission != nil {
		add(strWrap(orgPolicy.DefaultMemberPermission), "default_member_permission", "org.default_member_permission")
	}
	if orgPolicy.MemberCanCreateRepos != nil {
		add(boolWrap(orgPolicy.MemberCanCreateRepos), "member_can_create_repos", "org.member_can_create_repos")
	}
	if orgPolicy.MemberCanForkPrivateRepos != nil {
		add(boolWrap(orgPolicy.MemberCanForkPrivateRepos), "member_can_fork_private_repos", "org.member_can_fork_private_repos")
	}
	if orgPolicy.SecurityManagerTeams != nil {
		add(cntWrap(orgPolicy.SecurityManagerTeams), "security_manager_teams", "org.security_manager_teams")
	}
	if orgPolicy.SecretScanningEnabledForNewRepos != nil {
		add(boolWrap(orgPolicy.SecretScanningEnabledForNewRepos), "secret_scanning_enabled_for_new_repos", "org.secret_scanning_enabled_for_new_repos")
	}
	if orgPolicy.SecretScanningPushProtectionEnabledForNewRepos != nil {
		add(boolWrap(orgPolicy.SecretScanningPushProtectionEnabledForNewRepos), "secret_scanning_push_protection_enabled_for_new_repos", "org.secret_scanning_push_protection_enabled_for_new_repos")
	}
	if orgPolicy.DependabotAlertsEnabledForNewRepos != nil {
		add(boolWrap(orgPolicy.DependabotAlertsEnabledForNewRepos), "dependabot_alerts_enabled_for_new_repos", "org.dependabot_alerts_enabled_for_new_repos")
	}
	if orgPolicy.DependabotSecurityUpdatesEnabledForNewRepos != nil {
		add(boolWrap(orgPolicy.DependabotSecurityUpdatesEnabledForNewRepos), "dependabot_security_updates_enabled_for_new_repos", "org.dependabot_security_updates_enabled_for_new_repos")
	}
	if orgPolicy.DependencyGraphEnabledForNewRepos != nil {
		add(boolWrap(orgPolicy.DependencyGraphEnabledForNewRepos), "dependency_graph_enabled_for_new_repos", "org.dependency_graph_enabled_for_new_repos")
	}
	if orgPolicy.AdvancedSecurityEnabledForNewRepos != nil {
		add(boolWrap(orgPolicy.AdvancedSecurityEnabledForNewRepos), "advanced_security_enabled_for_new_repos", "org.advanced_security_enabled_for_new_repos")
	}
	if orgPolicy.WebCommitSignoffRequired != nil {
		add(boolWrap(orgPolicy.WebCommitSignoffRequired), "web_commit_signoff_required", "org.web_commit_signoff_required")
	}
	return out
}

// sevHolder satisfies the anonymous "has severity" interface used
// by emitUnknownForOrg. Existence is justified only by the
// rule-type-erased iteration above.
type sevHolder struct{ s compliance.Severity }

func (h sevHolder) severity() compliance.Severity { return h.s }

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

// evaluateBoolPtrControl evaluates a *bool control under a repo policy.
//
// nil actual means the control could not be observed (permission denied or
// feature unavailable) — Outcome is Unknown, and severity is preserved from
// the policy. We do not collapse Unknown into Fail or downgrade severity:
// an unobservable critical control is something an operator must triage,
// not a "none"-level SARIF entry that GitHub Code Scanning hides.
//
// See docs/spec/evaluator.md §2 for the universal properties enforced here.
func evaluateBoolPtrControl(controlID string, policyIDs []string, actual *bool, rule *BoolRule, loc compliance.Location) EvaluationResult {
	return evaluateOptionalBool(controlID, policyIDs, actual, rule, loc, "repo-policy")
}

// evaluateOrgBoolPtrControl evaluates a *bool control under an org policy.
// Same semantics as evaluateBoolPtrControl but with the "org-default"
// PolicySource so downstream consumers can distinguish org-wide rules
// from repo-scoped ones.
func evaluateOrgBoolPtrControl(controlID string, policyIDs []string, actual *bool, rule *BoolRule, loc compliance.Location) EvaluationResult {
	return evaluateOptionalBool(controlID, policyIDs, actual, rule, loc, "org-default")
}

// evaluateForkPRBoolControl evaluates a fork-PR workflow *bool control.
// Identical semantics to evaluateBoolPtrControl; the wrapper exists to
// preserve the existing call sites until they migrate to a rule registry.
func evaluateForkPRBoolControl(controlID string, policyIDs []string, actual *bool, rule *BoolRule, loc compliance.Location) EvaluationResult {
	return evaluateOptionalBool(controlID, policyIDs, actual, rule, loc, "repo-policy")
}

func evaluateOptionalBool(controlID string, policyIDs []string, actual *bool, rule *BoolRule, loc compliance.Location, source string) EvaluationResult {
	result := EvaluationResult{
		ControlID:           controlID,
		AssociatedPolicyIDs: policyIDs,
		Severity:            rule.Severity,
		SeverityLevel:       rule.Severity.String(),
		SeverityNumeric:     int(rule.Severity),
		Location:            loc,
		PolicySource:        source,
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
//
// A declared threshold field (e.g. MaxOpenCritical non-nil) ALWAYS
// produces exactly one result, per §2.5 totality. If the threshold is
// set but the alert count is unobservable (Severity.Critical nil), the
// result is OutcomeUnknown — the rule was considered and could not be
// evaluated, not silently skipped.
func evaluateDependabotAlerts(controls *collector.RepoControls, rule *DependabotAlertThreshold, loc compliance.Location) []EvaluationResult {
	type bucket struct {
		controlID string
		policyID  string
		max       *int // policy threshold (nil = not declared)
		count     *int // observed alert count (nil = unobservable)
	}
	var observedSeverity *collector.DependabotAlertSeverity
	if controls.DependabotAlerts != nil {
		observedSeverity = controls.DependabotAlerts.Severity
	}

	buckets := []bucket{
		{"dependabot_alerts_critical", "repo.alerts.dependabot.critical", rule.MaxOpenCritical, nil},
		{"dependabot_alerts_high", "repo.alerts.dependabot.high", rule.MaxOpenHigh, nil},
		{"dependabot_alerts_medium", "repo.alerts.dependabot.medium", rule.MaxOpenMedium, nil},
		{"dependabot_alerts_low", "repo.alerts.dependabot.low", rule.MaxOpenLow, nil},
	}
	if observedSeverity != nil {
		buckets[0].count = observedSeverity.Critical
		buckets[1].count = observedSeverity.High
		buckets[2].count = observedSeverity.Medium
		buckets[3].count = observedSeverity.Low
	}

	results := make([]EvaluationResult, 0, len(buckets))
	for _, b := range buckets {
		if b.max == nil {
			continue // threshold not declared in policy — rule not applicable
		}
		result := ruleResult(b.controlID, []string{b.policyID},
			rule.Severity, compliance.OutcomeUnknown, loc)
		if b.count != nil {
			if *b.count > *b.max {
				result.Outcome = compliance.OutcomeFail
				result.Expected = fmt.Sprintf("≤ %d", *b.max)
				result.Actual = *b.count
			} else {
				result.Outcome = compliance.OutcomePass
			}
		}
		results = append(results, result)
	}
	return results
}
