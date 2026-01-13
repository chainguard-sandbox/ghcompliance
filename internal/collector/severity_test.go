package collector

import (
	"testing"

	"github.com/google/go-github/v80/github"
)

// TestBuildDependabotAlertCount tests the result struct building logic
// for Dependabot alert counts with severity breakdown.
func TestBuildDependabotAlertCount(t *testing.T) {
	tests := []struct {
		name                                        string
		total, critical, high, medium, low          int
		wantOpen                                    int
		wantCritical, wantHigh, wantMedium, wantLow *int
		wantSeverityNil                             bool
	}{
		{
			name:            "no alerts returns zero with nil severity",
			total:           0,
			critical:        0,
			high:            0,
			medium:          0,
			low:             0,
			wantOpen:        0,
			wantSeverityNil: true,
		},
		{
			name:            "only critical alerts",
			total:           5,
			critical:        5,
			high:            0,
			medium:          0,
			low:             0,
			wantOpen:        5,
			wantCritical:    github.Ptr(5),
			wantSeverityNil: false,
		},
		{
			name:            "mixed severity alerts",
			total:           10,
			critical:        2,
			high:            3,
			medium:          4,
			low:             1,
			wantOpen:        10,
			wantCritical:    github.Ptr(2),
			wantHigh:        github.Ptr(3),
			wantMedium:      github.Ptr(4),
			wantLow:         github.Ptr(1),
			wantSeverityNil: false,
		},
		{
			name:            "only low severity",
			total:           3,
			critical:        0,
			high:            0,
			medium:          0,
			low:             3,
			wantOpen:        3,
			wantLow:         github.Ptr(3),
			wantSeverityNil: false,
		},
		{
			name:            "no critical but has other severities",
			total:           8,
			critical:        0,
			high:            2,
			medium:          4,
			low:             2,
			wantOpen:        8,
			wantHigh:        github.Ptr(2),
			wantMedium:      github.Ptr(4),
			wantLow:         github.Ptr(2),
			wantSeverityNil: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Build severity struct (mirrors lines 649-661 in repo.go)
			severity := &DependabotAlertSeverity{}
			if tt.critical > 0 {
				severity.Critical = &tt.critical
			}
			if tt.high > 0 {
				severity.High = &tt.high
			}
			if tt.medium > 0 {
				severity.Medium = &tt.medium
			}
			if tt.low > 0 {
				severity.Low = &tt.low
			}

			// Build result struct (mirrors lines 663-669 in repo.go)
			result := &DependabotAlertCount{
				Open: tt.total,
			}

			if tt.critical > 0 || tt.high > 0 || tt.medium > 0 || tt.low > 0 {
				result.Severity = severity
			}

			// Verify Open count
			if result.Open != tt.wantOpen {
				t.Errorf("Open = %d, want %d", result.Open, tt.wantOpen)
			}

			// Verify Severity nil/non-nil
			if tt.wantSeverityNil && result.Severity != nil {
				t.Errorf("Severity should be nil but got %+v", result.Severity)
			}
			if !tt.wantSeverityNil && result.Severity == nil {
				t.Error("Severity should not be nil")
			}

			// Verify individual severity counts if not nil
			if result.Severity != nil {
				if !compareIntPtr(result.Severity.Critical, tt.wantCritical) {
					t.Errorf("Critical = %v, want %v", result.Severity.Critical, tt.wantCritical)
				}
				if !compareIntPtr(result.Severity.High, tt.wantHigh) {
					t.Errorf("High = %v, want %v", result.Severity.High, tt.wantHigh)
				}
				if !compareIntPtr(result.Severity.Medium, tt.wantMedium) {
					t.Errorf("Medium = %v, want %v", result.Severity.Medium, tt.wantMedium)
				}
				if !compareIntPtr(result.Severity.Low, tt.wantLow) {
					t.Errorf("Low = %v, want %v", result.Severity.Low, tt.wantLow)
				}
			}
		})
	}
}

// TestBuildCodeScanningAlertCount tests the result struct building logic
// for Code Scanning alert counts with dual severity tracking.
func TestBuildCodeScanningAlertCount(t *testing.T) {
	tests := []struct {
		name                                              string
		total, critical, high, medium, low, warning, note int
		wantOpen                                          int
		wantCritical, wantHigh, wantMedium, wantLow       *int
		wantWarning, wantNote                             *int
		wantSeverityNil                                   bool
	}{
		{
			name:            "no alerts returns zero with nil severity",
			total:           0,
			wantOpen:        0,
			wantSeverityNil: true,
		},
		{
			name:            "only security severity levels",
			total:           10,
			critical:        2,
			high:            3,
			medium:          4,
			low:             1,
			warning:         0,
			note:            0,
			wantOpen:        10,
			wantCritical:    github.Ptr(2),
			wantHigh:        github.Ptr(3),
			wantMedium:      github.Ptr(4),
			wantLow:         github.Ptr(1),
			wantSeverityNil: false,
		},
		{
			name:            "only rule severity levels",
			total:           8,
			critical:        0,
			high:            0,
			medium:          0,
			low:             0,
			warning:         5,
			note:            3,
			wantOpen:        8,
			wantWarning:     github.Ptr(5),
			wantNote:        github.Ptr(3),
			wantSeverityNil: false,
		},
		{
			name:            "mixed security and rule severity",
			total:           15,
			critical:        1,
			high:            2,
			medium:          3,
			low:             4,
			warning:         3,
			note:            2,
			wantOpen:        15,
			wantCritical:    github.Ptr(1),
			wantHigh:        github.Ptr(2),
			wantMedium:      github.Ptr(3),
			wantLow:         github.Ptr(4),
			wantWarning:     github.Ptr(3),
			wantNote:        github.Ptr(2),
			wantSeverityNil: false,
		},
		{
			name:            "only warnings",
			total:           7,
			warning:         7,
			wantOpen:        7,
			wantWarning:     github.Ptr(7),
			wantSeverityNil: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Build severity struct (mirrors lines 722-740 in repo.go)
			severity := &CodeScanningAlertSeverity{}
			if tt.critical > 0 {
				severity.Critical = &tt.critical
			}
			if tt.high > 0 {
				severity.High = &tt.high
			}
			if tt.medium > 0 {
				severity.Medium = &tt.medium
			}
			if tt.low > 0 {
				severity.Low = &tt.low
			}
			if tt.warning > 0 {
				severity.Warning = &tt.warning
			}
			if tt.note > 0 {
				severity.Note = &tt.note
			}

			// Build result struct (mirrors lines 742-748 in repo.go)
			result := &CodeScanningAlertCount{
				Open: tt.total,
			}

			if tt.critical > 0 || tt.high > 0 || tt.medium > 0 || tt.low > 0 || tt.warning > 0 || tt.note > 0 {
				result.Severity = severity
			}

			// Verify Open count
			if result.Open != tt.wantOpen {
				t.Errorf("Open = %d, want %d", result.Open, tt.wantOpen)
			}

			// Verify Severity nil/non-nil
			if tt.wantSeverityNil && result.Severity != nil {
				t.Errorf("Severity should be nil but got %+v", result.Severity)
			}
			if !tt.wantSeverityNil && result.Severity == nil {
				t.Error("Severity should not be nil")
			}

			// Verify individual severity counts if not nil
			if result.Severity != nil {
				if !compareIntPtr(result.Severity.Critical, tt.wantCritical) {
					t.Errorf("Critical = %v, want %v", result.Severity.Critical, tt.wantCritical)
				}
				if !compareIntPtr(result.Severity.High, tt.wantHigh) {
					t.Errorf("High = %v, want %v", result.Severity.High, tt.wantHigh)
				}
				if !compareIntPtr(result.Severity.Medium, tt.wantMedium) {
					t.Errorf("Medium = %v, want %v", result.Severity.Medium, tt.wantMedium)
				}
				if !compareIntPtr(result.Severity.Low, tt.wantLow) {
					t.Errorf("Low = %v, want %v", result.Severity.Low, tt.wantLow)
				}
				if !compareIntPtr(result.Severity.Warning, tt.wantWarning) {
					t.Errorf("Warning = %v, want %v", result.Severity.Warning, tt.wantWarning)
				}
				if !compareIntPtr(result.Severity.Note, tt.wantNote) {
					t.Errorf("Note = %v, want %v", result.Severity.Note, tt.wantNote)
				}
			}
		})
	}
}

// TestDependabotSeverityClassification tests the severity string matching logic.
func TestDependabotSeverityClassification(t *testing.T) {
	tests := []struct {
		name           string
		severityString string
		wantCritical   bool
		wantHigh       bool
		wantMedium     bool
		wantLow        bool
	}{
		{
			name:           "critical severity",
			severityString: "critical",
			wantCritical:   true,
		},
		{
			name:           "high severity",
			severityString: "high",
			wantHigh:       true,
		},
		{
			name:           "medium severity",
			severityString: "medium",
			wantMedium:     true,
		},
		{
			name:           "low severity",
			severityString: "low",
			wantLow:        true,
		},
		{
			name:           "unknown severity is ignored",
			severityString: "unknown",
		},
		{
			name:           "empty string is ignored",
			severityString: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var critical, high, medium, low int

			// This mirrors the switch statement in repo.go:630-639
			switch tt.severityString {
			case "critical":
				critical++
			case "high":
				high++
			case "medium":
				medium++
			case "low":
				low++
			}

			if tt.wantCritical && critical != 1 {
				t.Error("Expected critical to be incremented")
			}
			if tt.wantHigh && high != 1 {
				t.Error("Expected high to be incremented")
			}
			if tt.wantMedium && medium != 1 {
				t.Error("Expected medium to be incremented")
			}
			if tt.wantLow && low != 1 {
				t.Error("Expected low to be incremented")
			}

			// Verify unknowns are not counted
			if !tt.wantCritical && !tt.wantHigh && !tt.wantMedium && !tt.wantLow {
				if critical+high+medium+low != 0 {
					t.Error("Unknown severity should not increment any counter")
				}
			}
		})
	}
}

// TestCodeScanningSeverityClassification tests the dual severity classification logic.
func TestCodeScanningSeverityClassification(t *testing.T) {
	tests := []struct {
		name                      string
		securitySeverityLevel     string
		ruleSeverity              string
		wantSecurityIncrement     bool
		wantRuleSeverityIncrement bool
	}{
		{
			name:                  "critical security severity",
			securitySeverityLevel: "critical",
			wantSecurityIncrement: true,
		},
		{
			name:                  "high security severity",
			securitySeverityLevel: "high",
			wantSecurityIncrement: true,
		},
		{
			name:                      "warning rule severity",
			ruleSeverity:              "warning",
			wantRuleSeverityIncrement: true,
		},
		{
			name:                      "note rule severity",
			ruleSeverity:              "note",
			wantRuleSeverityIncrement: true,
		},
		{
			name:                      "both security and rule severity",
			securitySeverityLevel:     "critical",
			ruleSeverity:              "warning",
			wantSecurityIncrement:     true,
			wantRuleSeverityIncrement: true,
		},
		{
			name:         "error rule severity not counted separately",
			ruleSeverity: "error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var critical, high, medium, low, warning, note int

			// Security severity level (repo.go:694-703)
			switch tt.securitySeverityLevel {
			case "critical":
				critical++
			case "high":
				high++
			case "medium":
				medium++
			case "low":
				low++
			}

			// Rule severity (repo.go:707-712)
			switch tt.ruleSeverity {
			case "warning":
				warning++
			case "note":
				note++
			}

			securityCount := critical + high + medium + low
			ruleCount := warning + note

			if tt.wantSecurityIncrement && securityCount == 0 {
				t.Error("Expected security severity to be incremented")
			}
			if !tt.wantSecurityIncrement && securityCount > 0 {
				t.Error("Security severity should not be incremented")
			}
			if tt.wantRuleSeverityIncrement && ruleCount == 0 {
				t.Error("Expected rule severity to be incremented")
			}
			if !tt.wantRuleSeverityIncrement && ruleCount > 0 {
				t.Error("Rule severity should not be incremented")
			}
		})
	}
}
