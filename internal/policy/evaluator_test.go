package policy

import (
	"testing"

	"github.com/chainguard-sandbox/ghcompliance/internal/collector"
	"github.com/chainguard-sandbox/ghcompliance/pkg/compliance"
)

// TestEvaluateOptionalBool_Outcomes pins the trichotomy that the evaluator
// must preserve: a *bool control yields Pass, Fail, or Unknown — and Unknown
// must retain the policy's stated severity rather than being demoted to Info.
//
// Regression for the four-panel finding: previously, nil actuals were
// recorded as Passed=false with severity force-downgraded to Info, which
// maps to SARIF level "none" and is invisible in GitHub Code Scanning.
// An unobserved critical control must not silently become an info-level
// non-finding.
func TestEvaluateOptionalBool_Outcomes(t *testing.T) {
	t.Parallel()

	truth := true
	falsity := false

	rule := &BoolRule{
		Required: true,
		Severity: compliance.SeverityCritical,
	}

	tests := []struct {
		name            string
		actual          *bool
		wantOutcome     compliance.Outcome
		wantSeverity    compliance.Severity
		wantExpectedSet bool
	}{
		{
			name:            "observed and matches required: Pass",
			actual:          &truth,
			wantOutcome:     compliance.OutcomePass,
			wantSeverity:    compliance.SeverityCritical,
			wantExpectedSet: false,
		},
		{
			name:            "observed and violates required: Fail with policy severity",
			actual:          &falsity,
			wantOutcome:     compliance.OutcomeFail,
			wantSeverity:    compliance.SeverityCritical,
			wantExpectedSet: true,
		},
		{
			name:            "unobserved: Unknown preserves policy severity",
			actual:          nil,
			wantOutcome:     compliance.OutcomeUnknown,
			wantSeverity:    compliance.SeverityCritical,
			wantExpectedSet: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := evaluateOptionalBool(
				"test_control",
				[]string{"test.control"},
				tc.actual,
				rule,
				compliance.Location{Organization: "org"},
				"repo-policy",
			)

			if got.Outcome != tc.wantOutcome {
				t.Errorf("Outcome = %q, want %q", got.Outcome, tc.wantOutcome)
			}
			if got.Severity != tc.wantSeverity {
				t.Errorf("Severity = %v, want %v (an Unknown must not downgrade severity)", got.Severity, tc.wantSeverity)
			}
			if got.SeverityLevel != tc.wantSeverity.String() {
				t.Errorf("SeverityLevel = %q, want %q", got.SeverityLevel, tc.wantSeverity.String())
			}
			if (got.Expected != nil) != tc.wantExpectedSet {
				t.Errorf("Expected set = %v, want %v", got.Expected != nil, tc.wantExpectedSet)
			}
		})
	}
}

// TestEvaluateRepo_UnknownPreservesSeverity exercises the bug at the
// EvaluateRepo seam: a repo whose SecretScanning control could not be
// observed must surface as Unknown at the rule's stated severity, not as
// a downgraded Info.
func TestEvaluateRepo_UnknownPreservesSeverity(t *testing.T) {
	t.Parallel()

	repoPolicy := &RepoPolicy{
		SecretScanning: &BoolRule{
			Required: true,
			Severity: compliance.SeverityCritical,
		},
	}
	pol := &CompliancePolicy{
		Spec: PolicySpec{Repository: repoPolicy},
	}
	e := NewEvaluator(pol)

	controls := &collector.RepoControls{
		Organization:   "org",
		Repository:     "repo",
		SecretScanning: nil, // permission denied
	}

	results := e.EvaluateRepo(controls, repoPolicy)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	r := results[0]
	if r.Outcome != compliance.OutcomeUnknown {
		t.Errorf("Outcome = %q, want %q", r.Outcome, compliance.OutcomeUnknown)
	}
	if r.Severity != compliance.SeverityCritical {
		t.Errorf("Severity = %v, want %v — Unknown must not be downgraded to Info", r.Severity, compliance.SeverityCritical)
	}
}
