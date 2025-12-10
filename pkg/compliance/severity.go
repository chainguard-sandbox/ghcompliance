// Package compliance provides severity level handling for GitHub compliance checking.
package compliance

import "strings"

// String returns the string representation of the severity level.
func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "critical"
	case SeverityHigh:
		return "high"
	case SeverityMedium:
		return "medium"
	case SeverityLow:
		return "low"
	case SeverityInfo:
		return "info"
	default:
		return "unknown"
	}
}

// ToSARIFLevel converts the severity to a SARIF level string.
// SARIF levels: "error", "warning", "note", "none"
func (s Severity) ToSARIFLevel() string {
	switch s {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	case SeverityLow:
		return "note"
	case SeverityInfo:
		return "none"
	default:
		return "warning"
	}
}

// ParseSeverity parses a severity string into a Severity value.
func ParseSeverity(s string) Severity {
	switch strings.ToLower(s) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium":
		return SeverityMedium
	case "low":
		return SeverityLow
	case "info", "informational":
		return SeverityInfo
	default:
		return SeverityMedium // Default to medium if unknown
	}
}
