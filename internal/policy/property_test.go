// Property-based tests for the evaluator.
//
// Each test in this file pins a universal property declared in
// docs/spec/evaluator.md §2. They are deliberately combinatorial rather
// than randomized: the input space for each property is small enough
// to enumerate exhaustively, and exhaustive enumeration produces
// failures that name the offending input directly. No external
// property-testing library is required.
//
// If you add a new evaluator behavior, you must either preserve every
// property here or amend docs/spec/evaluator.md first.

package policy

import (
	"reflect"
	"testing"

	"github.com/chainguard-sandbox/ghcompliance/internal/collector"
	"github.com/chainguard-sandbox/ghcompliance/pkg/compliance"
)

// boolStates enumerates the three observation states for a *bool field:
// nil (unobservable), false (observed-false), true (observed-true).
func boolStates() []*bool {
	t, f := true, false
	return []*bool{nil, &f, &t}
}

// severities enumerates every defined severity. The property tests run
// across all of them to detect severity-specific demotion.
func severities() []compliance.Severity {
	return []compliance.Severity{
		compliance.SeverityCritical,
		compliance.SeverityHigh,
		compliance.SeverityMedium,
		compliance.SeverityLow,
		compliance.SeverityInfo,
	}
}

// TestProperty_SeverityPreservation enforces spec §2.1: every result's
// severity equals its source rule's severity, for every combination of
// observation state and rule severity.
//
// Regression target: the previous implementation force-set Unknown
// outcomes to SeverityInfo, mapping critical-severity unobservables to
// SARIF level "none" — invisible in GitHub Code Scanning.
func TestProperty_SeverityPreservation(t *testing.T) {
	t.Parallel()

	for _, sev := range severities() {
		for _, required := range []bool{true, false} {
			for _, actual := range boolStates() {
				t.Run("", func(t *testing.T) {
					t.Parallel()

					rule := &BoolRule{Required: required, Severity: sev}
					got := evaluateOptionalBool(
						"prop_control",
						[]string{"prop.control"},
						actual,
						rule,
						compliance.Location{Organization: "org"},
					)

					if got.Severity != sev {
						t.Errorf("severity drifted: required=%v actual=%v: got %v, want %v",
							required, ptrStr(actual), got.Severity, sev)
					}
					if got.SeverityLevel != sev.String() {
						t.Errorf("severity level drifted: got %q, want %q",
							got.SeverityLevel, sev.String())
					}
					if got.SeverityNumeric != int(sev) {
						t.Errorf("severity numeric drifted: got %d, want %d",
							got.SeverityNumeric, int(sev))
					}
				})
			}
		}
	}
}

// TestProperty_ExpectedActualLocality enforces spec §2.2: Expected and
// Actual are set iff Outcome == Fail. Pass and Unknown carry neither.
func TestProperty_ExpectedActualLocality(t *testing.T) {
	t.Parallel()

	rule := &BoolRule{Required: true, Severity: compliance.SeverityHigh}

	for _, actual := range boolStates() {
		t.Run(ptrStr(actual), func(t *testing.T) {
			t.Parallel()

			got := evaluateOptionalBool(
				"prop_control",
				[]string{"prop.control"},
				actual,
				rule,
				compliance.Location{Organization: "org"},
			)

			hasExpected := got.Expected != nil
			hasActual := got.Actual != nil
			isFail := got.Outcome == compliance.OutcomeFail

			if hasExpected != isFail {
				t.Errorf("Expected presence (%v) must equal Outcome==Fail (%v); got Outcome=%q",
					hasExpected, isFail, got.Outcome)
			}
			if hasActual != isFail {
				t.Errorf("Actual presence (%v) must equal Outcome==Fail (%v); got Outcome=%q",
					hasActual, isFail, got.Outcome)
			}
		})
	}
}

// TestProperty_Determinism enforces spec §2.3: equal inputs produce
// equal outputs. Run EvaluateRepo twice on a battery of constructed
// inputs and require DeepEqual results.
//
// This is the canary for accidental I/O, accidental randomness, or
// non-deterministic map iteration leaking into the result order.
func TestProperty_Determinism(t *testing.T) {
	t.Parallel()

	// Build a non-trivial policy that touches multiple rule families.
	pol := &CompliancePolicy{
		Spec: PolicySpec{
			Repository: &RepoPolicy{
				SecretScanning: &BoolRule{
					Required: true,
					Severity: compliance.SeverityCritical,
				},
				PushProtection: &BoolRule{
					Required: true,
					Severity: compliance.SeverityHigh,
				},
				HasCodeowners: &BoolRule{
					Required: true,
					Severity: compliance.SeverityMedium,
				},
			},
		},
	}
	e := NewEvaluator(pol)

	// Three observation states crossed with three rule fields: 27 cases.
	for _, ss := range boolStates() {
		for _, pp := range boolStates() {
			for _, co := range boolStates() {
				name := ptrStr(ss) + "/" + ptrStr(pp) + "/" + ptrStr(co)
				t.Run(name, func(t *testing.T) {
					t.Parallel()

					controls := &collector.RepoControls{
						Organization:   "org",
						Repository:     "repo",
						SecretScanning: ss,
						PushProtection: pp,
						HasCodeowners:  co,
					}
					a := e.EvaluateRepo(controls, pol.Spec.Repository)
					b := e.EvaluateRepo(controls, pol.Spec.Repository)
					if !reflect.DeepEqual(a, b) {
						t.Errorf("non-deterministic: two calls produced different results\nfirst:  %#v\nsecond: %#v", a, b)
					}
				})
			}
		}
	}
}

// TestProperty_NoSilentDowngrade enforces spec §2.4: no code path
// substitutes SeverityInfo (or any other severity) when actual is nil.
// This is the explicit guard against the original bug class — kept as
// a separate test from severity-preservation so that a regression on
// "info as a sentinel for unknown" is named directly.
func TestProperty_NoSilentDowngrade(t *testing.T) {
	t.Parallel()

	// Critical rule, unobservable control: must remain Critical.
	rule := &BoolRule{Required: true, Severity: compliance.SeverityCritical}
	got := evaluateOptionalBool(
		"prop_control",
		[]string{"prop.control"},
		nil,
		rule,
		compliance.Location{Organization: "org"},
	)
	if got.Outcome != compliance.OutcomeUnknown {
		t.Fatalf("nil actual must produce Unknown, got %q", got.Outcome)
	}
	if got.Severity == compliance.SeverityInfo {
		t.Errorf("severity silently downgraded to Info — this is the original bug; see docs/spec/evaluator.md §2.4")
	}
	if got.Severity != compliance.SeverityCritical {
		t.Errorf("severity = %v, want Critical", got.Severity)
	}
}

// TestProperty_Totality enforces spec §2 totality: for every applicable
// policy rule, EvaluateRepo produces exactly one EvaluationResult — Pass,
// Fail, Unknown, or Skipped. Absence-from-results is no longer permitted
// for any reason. Exception-matched and parent-control-nil paths must
// emit Skipped and Unknown respectively.
//
// Regression target for I3: rules previously vanished silently when the
// parent control was not collected or when an exception matched. A SARIF
// consumer could not distinguish "this rule passed" from "this rule was
// never evaluated."
func TestProperty_Totality(t *testing.T) {
	t.Parallel()

	repoPolicy := &RepoPolicy{
		SecretScanning: &BoolRule{Required: true, Severity: compliance.SeverityCritical,
			Exceptions: []Exception{{Pattern: "exempt-.*", Reason: "test"}}},
		PushProtection: &BoolRule{Required: true, Severity: compliance.SeverityCritical},
		HasCodeowners:  &BoolRule{Required: true, Severity: compliance.SeverityHigh},
		SHAPinningRequired: &BoolRule{Required: true, Severity: compliance.SeverityHigh,
			Exceptions: []Exception{{Pattern: "legacy-.*"}}},
	}
	pol := &CompliancePolicy{Spec: PolicySpec{Repository: repoPolicy}}
	e := NewEvaluator(pol)

	// For every repository × every applicable rule, exactly one
	// result must appear. The applicable-rule count is 4 (the four
	// declared above); each name must surface.
	expectedControlIDs := []string{
		"secret_scanning",
		"push_protection",
		"has_codeowners",
		"sha_pinning_required",
	}

	cases := []struct {
		repoName    string
		actions     *collector.ActionsPermissions // nil = not observed
		description string
	}{
		{"normal-repo", &collector.ActionsPermissions{}, "no exception, no missing parent"},
		{"exempt-repo", &collector.ActionsPermissions{}, "matches secret_scanning exception"},
		{"legacy-bad", &collector.ActionsPermissions{}, "matches sha_pinning exception"},
		{"normal-no-actions", nil, "ActionsPermissions parent nil → sha_pinning Unknown"},
	}

	for _, tc := range cases {
		t.Run(tc.repoName+"/"+tc.description, func(t *testing.T) {
			t.Parallel()

			controls := &collector.RepoControls{
				Organization:       "org",
				Repository:         tc.repoName,
				ActionsPermissions: tc.actions,
			}
			results := e.EvaluateRepo(controls, repoPolicy)

			// Totality: every applicable rule produces one result.
			if len(results) != len(expectedControlIDs) {
				t.Errorf("totality violation: got %d results, want %d (one per applicable rule)",
					len(results), len(expectedControlIDs))
			}

			seen := make(map[string]compliance.Outcome)
			for _, r := range results {
				if _, dup := seen[r.ControlID]; dup {
					t.Errorf("rule %q produced more than one result", r.ControlID)
				}
				seen[r.ControlID] = r.Outcome
			}
			for _, id := range expectedControlIDs {
				if _, ok := seen[id]; !ok {
					t.Errorf("rule %q produced no result — totality violation", id)
				}
			}
		})
	}
}

// TestProperty_Totality_OutcomesByCase verifies the *specific* outcome
// each rule produces for representative input shapes. This complements
// the cardinality check above with the semantic content of each result.
func TestProperty_Totality_OutcomesByCase(t *testing.T) {
	t.Parallel()

	repoPolicy := &RepoPolicy{
		SecretScanning: &BoolRule{Required: true, Severity: compliance.SeverityCritical,
			Exceptions: []Exception{{Pattern: "exempt-.*"}}},
		SHAPinningRequired: &BoolRule{Required: true, Severity: compliance.SeverityHigh},
	}
	pol := &CompliancePolicy{Spec: PolicySpec{Repository: repoPolicy}}
	e := NewEvaluator(pol)

	tt := true
	tests := []struct {
		name     string
		controls *collector.RepoControls
		wantByID map[string]compliance.Outcome
	}{
		{
			name: "exception match → Skipped; missing ActionsPermissions → Unknown",
			controls: &collector.RepoControls{
				Organization:   "org",
				Repository:     "exempt-foo",
				SecretScanning: &tt,
				// ActionsPermissions nil → sha_pinning Unknown
			},
			wantByID: map[string]compliance.Outcome{
				"secret_scanning":      compliance.OutcomeSkipped,
				"sha_pinning_required": compliance.OutcomeUnknown,
			},
		},
		{
			name: "all observed and passing → Pass",
			controls: &collector.RepoControls{
				Organization:       "org",
				Repository:         "good",
				SecretScanning:     &tt,
				ActionsPermissions: &collector.ActionsPermissions{SHAPinningRequired: &tt},
			},
			wantByID: map[string]compliance.Outcome{
				"secret_scanning":      compliance.OutcomePass,
				"sha_pinning_required": compliance.OutcomePass,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			results := e.EvaluateRepo(tc.controls, repoPolicy)
			got := make(map[string]compliance.Outcome)
			for _, r := range results {
				got[r.ControlID] = r.Outcome
			}
			for id, want := range tc.wantByID {
				if got[id] != want {
					t.Errorf("rule %q: outcome = %q, want %q", id, got[id], want)
				}
			}
		})
	}
}

func ptrStr(b *bool) string {
	switch {
	case b == nil:
		return "nil"
	case *b:
		return "true"
	default:
		return "false"
	}
}
