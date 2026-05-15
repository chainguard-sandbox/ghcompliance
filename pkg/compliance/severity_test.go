package compliance

import (
	"strings"
	"testing"
)

// TestParseSeverity_Accepted enumerates the closed set of valid severity
// strings and asserts each maps to the expected Severity value.
// Case-insensitive and the "informational" alias for "info" are both
// part of the accepted set.
func TestParseSeverity_Accepted(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want Severity
	}{
		{"critical", SeverityCritical},
		{"Critical", SeverityCritical},
		{"CRITICAL", SeverityCritical},
		{"high", SeverityHigh},
		{"medium", SeverityMedium},
		{"low", SeverityLow},
		{"info", SeverityInfo},
		{"informational", SeverityInfo},
		{"INFORMATIONAL", SeverityInfo},
	}

	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			got, err := ParseSeverity(tc.in)
			if err != nil {
				t.Fatalf("ParseSeverity(%q) returned unexpected error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("ParseSeverity(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

// TestParseSeverity_Rejected enforces the spec property: anything outside
// the closed accepted set MUST return an error. Silent defaults are the
// failure mode the panel review flagged — a `serverity: critical` typo
// loading as `medium` is exactly the kind of false confidence a
// compliance tool must never generate.
func TestParseSeverity_Rejected(t *testing.T) {
	t.Parallel()

	rejected := []string{
		"",           // empty: severity is required
		"  ",         // whitespace: not a known value
		"serverity",  // typo simulation
		"warn",       // adjacent but wrong
		"warning",    // SARIF level, not a severity
		"error",      // SARIF level, not a severity
		"none",       // SARIF level, not a severity
		"unknown",    // String() returns this for invalid Severity values
		"info!",      // trailing punctuation
		" critical",  // leading whitespace — strict
		"critical ",  // trailing whitespace — strict
		"crit",       // truncation
		"informativ", //nolint:misspell // intentional invalid input
	}

	for _, in := range rejected {
		t.Run(in, func(t *testing.T) {
			t.Parallel()
			got, err := ParseSeverity(in)
			if err == nil {
				t.Errorf("ParseSeverity(%q) should have errored, returned %v with nil error — this is the silent-default bug", in, got)
			}
			// The error message must name the input or list valid options
			// so the operator can fix the policy file.
			if err != nil && in != "" && !strings.Contains(err.Error(), in) && !strings.Contains(err.Error(), "expected") {
				t.Errorf("ParseSeverity(%q) error %q does not help diagnose the problem", in, err.Error())
			}
		})
	}
}

// TestParseSeverity_NoSilentDefault is the named regression guard against
// the original I4 bug. Previously, any unrecognized string returned
// SeverityMedium. This test asserts that nothing ever returns a Severity
// value silently from an unknown input — the function must error.
func TestParseSeverity_NoSilentDefault(t *testing.T) {
	t.Parallel()

	// The bug-case from the panel review.
	_, err := ParseSeverity("serverity")
	if err == nil {
		t.Fatal("ParseSeverity(\"serverity\") returned no error — silent default to medium is the I4 bug; see docs/spec/evaluator.md")
	}
}
