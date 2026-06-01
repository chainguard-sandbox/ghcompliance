// Copyright 2025 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"strings"
	"testing"

	"github.com/chainguard-sandbox/ghcompliance/internal/policy"
	"github.com/chainguard-sandbox/ghcompliance/pkg/compliance"
)

// TestSARIFLevelConstraint pins SARIF 2.1.0 §3.27.9: when `kind` is
// "notApplicable" or "review", `level` SHALL be "none" or absent.
// This is a regression guard against re-introducing the level-from-
// severity flow without the kind override.
func TestSARIFLevelConstraint(t *testing.T) {
	t.Parallel()

	loc := compliance.Location{Organization: "org", Repository: "repo"}
	tests := []struct {
		name     string
		outcome  compliance.Outcome
		severity compliance.Severity
		wantKind string
		wantLvl  string
	}{
		{"Skipped-Critical: kind notApplicable, level none",
			compliance.OutcomeSkipped, compliance.SeverityCritical, "notApplicable", "none"},
		{"Skipped-High: kind notApplicable, level none",
			compliance.OutcomeSkipped, compliance.SeverityHigh, "notApplicable", "none"},
		{"Unknown-Critical: kind review, level none",
			compliance.OutcomeUnknown, compliance.SeverityCritical, "review", "none"},
		{"Unknown-Medium: kind review, level none",
			compliance.OutcomeUnknown, compliance.SeverityMedium, "review", "none"},
		{"Fail-Critical: no kind, level error",
			compliance.OutcomeFail, compliance.SeverityCritical, "", "error"},
		{"Fail-Medium: no kind, level warning",
			compliance.OutcomeFail, compliance.SeverityMedium, "", "warning"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pol := &policy.CompliancePolicy{
				APIVersion: policy.PolicyAPIVersion,
				Kind:       policy.KindCompliancePolicy,
				Spec: policy.PolicySpec{
					Repository: &policy.RepoPolicy{
						SecretScanning: &policy.BoolRule{Required: true, Severity: tc.severity},
					},
				},
			}
			results := []policy.EvaluationResult{
				{
					ControlID:           "secret_scanning",
					AssociatedPolicyIDs: []string{"repo.secret_scanning"},
					Severity:            tc.severity,
					SeverityLevel:       tc.severity.String(),
					Outcome:             tc.outcome,
					Location:            loc,
					PolicySource:        "repo-policy",
				},
			}
			log, err := GenerateSARIF(results, pol)
			if err != nil {
				t.Fatalf("GenerateSARIF: %v", err)
			}
			if len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 {
				t.Fatalf("expected exactly one SARIF result, got %d runs / %d results",
					len(log.Runs), len(log.Runs[0].Results))
			}
			r := log.Runs[0].Results[0]
			if r.Kind != tc.wantKind {
				t.Errorf("Kind = %q, want %q", r.Kind, tc.wantKind)
			}
			if r.Level != tc.wantLvl {
				t.Errorf("Level = %q, want %q (SARIF 2.1.0 §3.27.9: kind=%q implies level=none)",
					r.Level, tc.wantLvl, tc.wantKind)
			}
		})
	}
}

// TestSARIFFailingMessageUsesDescription guards the message lookup: a
// failing result must surface the human-readable rule description, which is
// keyed by the prefixed policy ID (repo.secret_scanning), not the bare
// ControlID (secret_scanning) that never matched the map.
func TestSARIFFailingMessageUsesDescription(t *testing.T) {
	t.Parallel()

	pol := &policy.CompliancePolicy{
		APIVersion: policy.PolicyAPIVersion,
		Kind:       policy.KindCompliancePolicy,
		Spec: policy.PolicySpec{
			Repository: &policy.RepoPolicy{
				SecretScanning: &policy.BoolRule{Required: true, Severity: compliance.SeverityCritical},
			},
		},
	}
	results := []policy.EvaluationResult{
		{
			ControlID:           "secret_scanning",
			AssociatedPolicyIDs: []string{"repo.secret_scanning"},
			Severity:            compliance.SeverityCritical,
			SeverityLevel:       compliance.SeverityCritical.String(),
			Outcome:             compliance.OutcomeFail,
			Expected:            true,
			Actual:              false,
			Location:            compliance.Location{Organization: "org", Repository: "repo"},
			PolicySource:        "repo-policy",
		},
	}

	log, err := GenerateSARIF(results, pol)
	if err != nil {
		t.Fatalf("GenerateSARIF: %v", err)
	}
	got := log.Runs[0].Results[0].Message.Text
	want := defaultRuleDescriptions["repo.secret_scanning"]
	if !strings.Contains(got, want) {
		t.Errorf("message %q does not contain rule description %q (lookup fell back to generic text)", got, want)
	}
}

// TestSARIFScanStatus verifies that collection completeness is surfaced in
// the SARIF invocation (collector spec §4.2): non-complete scans set
// executionSuccessful=false and record scan_status; complete scans do not.
func TestSARIFScanStatus(t *testing.T) {
	t.Parallel()
	pol := &policy.CompliancePolicy{APIVersion: policy.PolicyAPIVersion, Kind: policy.KindCompliancePolicy}
	tests := []struct {
		status         string
		wantSuccessful bool
		wantProperty   string // "" means no Properties expected
	}{
		{"complete", true, ""},
		{"", true, ""},
		{"partial", false, "partial"},
		{"failed", false, "failed"},
	}
	for _, tc := range tests {
		t.Run(tc.status, func(t *testing.T) {
			t.Parallel()
			log, err := GenerateSARIFWithStatus(nil, pol, tc.status)
			if err != nil {
				t.Fatalf("GenerateSARIFWithStatus: %v", err)
			}
			inv := log.Runs[0].Invocations[0]
			if inv.ExecutionSuccessful != tc.wantSuccessful {
				t.Errorf("executionSuccessful = %v, want %v", inv.ExecutionSuccessful, tc.wantSuccessful)
			}
			if tc.wantProperty == "" {
				if inv.Properties != nil {
					t.Errorf("Properties = %+v, want nil for status %q", inv.Properties, tc.status)
				}
			} else {
				if inv.Properties == nil || inv.Properties.ScanStatus != tc.wantProperty {
					t.Errorf("Properties.ScanStatus = %+v, want %q", inv.Properties, tc.wantProperty)
				}
			}
		})
	}
}

// TestSARIFRuleRegistrationCoversAllEmittedIDs is the regression guard
// against the C6 finding: every ControlID/policyID the evaluator emits
// MUST have a corresponding entry in buildRulesFromPolicy. Without it,
// Go's zero-value map lookup gives every unregistered result a
// ruleIndex of 0 — pointing every finding at the first rule in the
// SARIF rules array.
//
// The test builds a policy with every supported field declared, runs
// it through GenerateSARIF, and asserts that every result's RuleIndex
// matches the position of its ruleId in the rules array.
func TestSARIFRuleRegistrationCoversAllEmittedIDs(t *testing.T) {
	t.Parallel()

	tt := true
	pol := &policy.CompliancePolicy{
		APIVersion: policy.PolicyAPIVersion,
		Kind:       policy.KindCompliancePolicy,
		Metadata:   policy.PolicyMetadata{Name: "test", Organization: "test-org"},
		Spec: policy.PolicySpec{
			Organization: &policy.OrgPolicy{
				TwoFactorRequired:                              &policy.BoolRule{Required: true, Severity: compliance.SeverityCritical},
				DefaultMemberPermission:                        &policy.StringRule{AllowedValues: []string{"read"}, Severity: compliance.SeverityHigh},
				MemberCanCreateRepos:                           &policy.BoolRule{Required: false, Severity: compliance.SeverityMedium},
				MemberCanForkPrivateRepos:                      &policy.BoolRule{Required: false, Severity: compliance.SeverityMedium},
				SecurityManagerTeams:                           &policy.CountRule{MinCount: 1, Severity: compliance.SeverityHigh},
				SecretScanningEnabledForNewRepos:               &policy.BoolRule{Required: true, Severity: compliance.SeverityCritical},
				SecretScanningPushProtectionEnabledForNewRepos: &policy.BoolRule{Required: true, Severity: compliance.SeverityCritical},
				DependabotAlertsEnabledForNewRepos:             &policy.BoolRule{Required: true, Severity: compliance.SeverityHigh},
				DependabotSecurityUpdatesEnabledForNewRepos:    &policy.BoolRule{Required: true, Severity: compliance.SeverityHigh},
				DependencyGraphEnabledForNewRepos:              &policy.BoolRule{Required: true, Severity: compliance.SeverityMedium},
				AdvancedSecurityEnabledForNewRepos:             &policy.BoolRule{Required: true, Severity: compliance.SeverityMedium},
				WebCommitSignoffRequired:                       &policy.BoolRule{Required: true, Severity: compliance.SeverityLow},
			},
			Repository: &policy.RepoPolicy{
				SecretScanning:             &policy.BoolRule{Required: true, Severity: compliance.SeverityCritical},
				PushProtection:             &policy.BoolRule{Required: true, Severity: compliance.SeverityCritical},
				DependabotAlerts:           &policy.BoolRule{Required: true, Severity: compliance.SeverityHigh},
				AdvancedSecurity:           &policy.BoolRule{Required: true, Severity: compliance.SeverityHigh},
				WebCommitSignoff:           &policy.BoolRule{Required: true, Severity: compliance.SeverityLow},
				HasCodeowners:              &policy.BoolRule{Required: true, Severity: compliance.SeverityLow},
				DefaultWorkflowPermissions: &policy.StringRule{AllowedValues: []string{"read"}, Severity: compliance.SeverityHigh},
				SHAPinningRequired:         &policy.BoolRule{Required: true, Severity: compliance.SeverityHigh},
				ForkPRWorkflowPermissions: &policy.ForkPRWorkflowRule{
					RequireApprovalForForkPRWorkflows: &policy.BoolRule{Required: true, Severity: compliance.SeverityCritical},
					SendWriteTokensToWorkflows:        &policy.BoolRule{Required: false, Severity: compliance.SeverityCritical},
					SendSecretsAndVariables:           &policy.BoolRule{Required: false, Severity: compliance.SeverityCritical},
				},
				BranchProtection: &policy.BranchProtectionRule{
					RequiredApprovingReviewCount: &policy.CountRule{MinCount: 1, Severity: compliance.SeverityHigh},
					RequireCodeOwnerReviews:      &policy.BoolRule{Required: true, Severity: compliance.SeverityMedium},
					DismissStaleReviews:          &policy.BoolRule{Required: true, Severity: compliance.SeverityMedium},
					EnforceAdmins:                &policy.BoolRule{Required: true, Severity: compliance.SeverityLow},
					RequireLinearHistory:         &policy.BoolRule{Required: true, Severity: compliance.SeverityLow},
					AllowForcePushes:             &policy.BoolRule{Required: false, Severity: compliance.SeverityHigh},
					AllowDeletions:               &policy.BoolRule{Required: false, Severity: compliance.SeverityHigh},
				},
				Rulesets: &policy.CountRule{MinCount: 1, Severity: compliance.SeverityMedium},
				Alerts: &policy.AlertsRule{
					SecretScanning: &policy.AlertThreshold{MaxOpen: 0, Severity: compliance.SeverityCritical},
					Dependabot: &policy.DependabotAlertThreshold{
						MaxOpenCritical: intPtr(0),
						MaxOpenHigh:     intPtr(5),
						Severity:        compliance.SeverityHigh,
					},
				},
			},
		},
	}

	// Synthesize one result for every policyID we expect the evaluator
	// to emit. (This test does NOT run the evaluator — it exercises
	// the rule-registration path directly so a new policyID surfaced
	// without a registration is caught by RuleIndex mismatch below.)
	loc := compliance.Location{Organization: "test-org", Repository: "test-repo"}
	expectedPolicyIDs := []string{
		"org.two_factor_required",
		"org.default_member_permission",
		"org.member_can_create_repos",
		"org.member_can_fork_private_repos",
		"org.security_manager_teams",
		"org.secret_scanning_enabled_for_new_repos",
		"org.secret_scanning_push_protection_enabled_for_new_repos",
		"org.dependabot_alerts_enabled_for_new_repos",
		"org.dependabot_security_updates_enabled_for_new_repos",
		"org.dependency_graph_enabled_for_new_repos",
		"org.advanced_security_enabled_for_new_repos",
		"org.web_commit_signoff_required",
		"repo.secret_scanning",
		"repo.push_protection",
		"repo.dependabot_alerts",
		"repo.advanced_security",
		"repo.web_commit_signoff",
		"repo.has_codeowners",
		"repo.default_workflow_permissions",
		"repo.sha_pinning_required",
		"repo.fork_pr_workflow_permissions.require_approval",
		"repo.fork_pr_workflow_permissions.send_write_tokens",
		"repo.fork_pr_workflow_permissions.send_secrets_and_variables",
		"repo.branch_protection.required_approving_review_count",
		"repo.branch_protection.require_code_owner_reviews",
		"repo.branch_protection.dismiss_stale_reviews",
		"repo.branch_protection.enforce_admins",
		"repo.branch_protection.require_linear_history",
		"repo.branch_protection.allow_force_pushes",
		"repo.branch_protection.allow_deletions",
		"repo.rulesets",
		"repo.alerts.secret_scanning",
		"repo.alerts.dependabot.critical",
		"repo.alerts.dependabot.high",
	}
	results := make([]policy.EvaluationResult, 0, len(expectedPolicyIDs))
	for _, pid := range expectedPolicyIDs {
		results = append(results, policy.EvaluationResult{
			ControlID:           pid,
			AssociatedPolicyIDs: []string{pid},
			Severity:            compliance.SeverityHigh,
			SeverityLevel:       "high",
			Outcome:             compliance.OutcomeFail,
			Location:            loc,
			PolicySource:        "test",
		})
	}

	log, err := GenerateSARIF(results, pol)
	if err != nil {
		t.Fatalf("GenerateSARIF: %v", err)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("expected 1 run, got %d", len(log.Runs))
	}
	rules := log.Runs[0].Tool.Driver.Rules
	sarifResults := log.Runs[0].Results

	// Build an id→position map from the rules array (the authoritative
	// SARIF representation).
	pos := make(map[string]int, len(rules))
	for i, r := range rules {
		pos[r.ID] = i
	}

	// Every result must have a matching rule whose position equals
	// the result's RuleIndex.
	_ = tt // appease linter when intPtr is the only consumer
	for _, r := range sarifResults {
		want, ok := pos[r.RuleID]
		if !ok {
			t.Errorf("ruleId %q is not registered in rules[]; ruleIndex=%d would point at %q (zero-value collision)",
				r.RuleID, r.RuleIndex, ruleAt(rules, 0))
			continue
		}
		if r.RuleIndex != want {
			t.Errorf("ruleId %q has RuleIndex=%d but is at rules[%d]; SARIF 2.1.0 §3.27.14 requires they match",
				r.RuleID, r.RuleIndex, want)
		}
	}
}

func ruleAt(rules []Rule, i int) string {
	if i < 0 || i >= len(rules) {
		return "(none)"
	}
	return rules[i].ID
}

func intPtr(v int) *int { return &v }
