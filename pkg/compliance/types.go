package compliance

import "time"

// Location identifies where a control or finding applies.
type Location struct {
	Organization string `json:"organization"`
	Repository   string `json:"repository,omitempty"`
}

// Control represents a collected GitHub control/setting.
type Control struct {
	Name     string   `json:"name"`
	Value    any      `json:"value,omitempty"` // nil if permission denied
	Found    bool     `json:"found"`           // false if permission denied
	Location Location `json:"location"`
}

// Finding represents a policy evaluation result.
type Finding struct {
	RuleID       string   `json:"rule_id"`
	Severity     string   `json:"severity"`
	Passed       bool     `json:"passed"`
	Message      string   `json:"message"`
	Location     Location `json:"location"`
	Expected     any      `json:"expected,omitempty"`
	Actual       any      `json:"actual,omitempty"`
	Remediation  string   `json:"remediation,omitempty"`
	PolicySource string   `json:"policy_source"` // "org-default" or "repo-override"
}

// ScanMetadata contains information about a compliance scan.
type ScanMetadata struct {
	Timestamp    time.Time     `json:"timestamp"`
	Duration     time.Duration `json:"duration_ms"`
	Organization string        `json:"organization"`
	Version      string        `json:"version"` // ghcompliance version
	Permissions  []string      `json:"permissions,omitempty"`
}

// EvaluationSummary summarizes policy evaluation results.
type EvaluationSummary struct {
	TotalRules int            `json:"total_rules"`
	Passed     int            `json:"passed"`
	Failed     int            `json:"failed"`
	BySeverity map[string]int `json:"by_severity"`
}

// Severity represents the severity level of a policy violation.
type Severity int

const (
	// SeverityCritical indicates a security-critical violation that must be fixed immediately.
	SeverityCritical Severity = iota

	// SeverityHigh indicates a high-priority security risk requiring urgent attention.
	SeverityHigh

	// SeverityMedium indicates a best practice violation that should be addressed.
	SeverityMedium

	// SeverityLow indicates a minor issue that can be addressed over time.
	SeverityLow

	// SeverityInfo is informational only and does not require action.
	SeverityInfo
)
