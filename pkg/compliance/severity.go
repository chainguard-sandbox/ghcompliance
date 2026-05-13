// Package compliance provides severity level handling for GitHub compliance checking.
package compliance

import (
	"fmt"
	"strings"
)

var (
	severityToString = map[Severity]string{
		SeverityCritical: "critical",
		SeverityHigh:     "high",
		SeverityMedium:   "medium",
		SeverityLow:      "low",
		SeverityInfo:     "info",
	}

	stringToSeverity = map[string]Severity{
		"critical":      SeverityCritical,
		"high":          SeverityHigh,
		"medium":        SeverityMedium,
		"low":           SeverityLow,
		"info":          SeverityInfo,
		"informational": SeverityInfo,
	}

	severityToSARIF = map[Severity]string{
		SeverityCritical: "error",
		SeverityHigh:     "error",
		SeverityMedium:   "warning",
		SeverityLow:      "note",
		SeverityInfo:     "none",
	}
)

// String returns the string representation of the severity level.
func (s Severity) String() string {
	if str, ok := severityToString[s]; ok {
		return str
	}
	return "unknown"
}

// ToSARIFLevel converts the severity to a SARIF level string.
// SARIF levels: "error", "warning", "note", "none"
func (s Severity) ToSARIFLevel() string {
	if level, ok := severityToSARIF[s]; ok {
		return level
	}
	return "warning"
}

// ParseSeverity parses a severity string into a Severity value.
//
// The input must be one of: "critical", "high", "medium", "low", "info",
// or the alias "informational". Comparison is case-insensitive.
//
// An empty string or any unrecognized value returns an error. We do NOT
// silently default to a "safe-looking" value — a compliance tool that
// interprets typos as `medium` is a generator of false confidence. A
// `serverity: critical` typo in a policy file must fail to load, not
// silently downgrade to medium.
func ParseSeverity(s string) (Severity, error) {
	if s == "" {
		return 0, fmt.Errorf("severity is required (one of: critical, high, medium, low, info)")
	}
	if sev, ok := stringToSeverity[strings.ToLower(s)]; ok {
		return sev, nil
	}
	return 0, fmt.Errorf("unknown severity %q (expected one of: critical, high, medium, low, info)", s)
}
