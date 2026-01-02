// Package compliance provides severity level handling for GitHub compliance checking.
package compliance

import "strings"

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
func ParseSeverity(s string) Severity {
	if sev, ok := stringToSeverity[strings.ToLower(s)]; ok {
		return sev
	}
	return SeverityMedium // Default to medium if unknown
}
