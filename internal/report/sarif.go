// Package report provides SARIF v2.1.0 report generation.
//
// The SARIF types are adapted from golang.org/x/vuln/internal/sarif
// which cannot be imported directly due to the internal package restriction.
//
// See https://www.oasis-open.org/committees/tc_home.php?wg_abbrev=sarif
package report

import (
	"fmt"
	"time"

	"github.com/chainguard-sandbox/ghcompliance/internal/policy"
	"github.com/chainguard-sandbox/ghcompliance/internal/version"
	"github.com/chainguard-sandbox/ghcompliance/pkg/compliance"
)

// SARIF schema URL.
const (
	// SchemaURL is the official OASIS SARIF 2.1.0 schema URL.
	SchemaURL = "https://json.schemastore.org/sarif-2.1.0.json"
)

// defaultRuleDescriptions provides human-readable descriptions for each rule.
var defaultRuleDescriptions = map[string]string{
	// Organization rules
	"org.two_factor_required":       "two-factor authentication must be enforced for all organization members",
	"org.default_member_permission": "default repository permission for organization members should be restrictive",
	"org.security_manager_teams":    "organization should have at least one security manager team designated",

	// Repository rules
	"repo.secret_scanning":              "secret scanning must be enabled to detect exposed credentials",
	"repo.push_protection":              "push protection must be enabled to prevent secrets from being pushed",
	"repo.dependabot_alerts":            "Dependabot alerts must be enabled to track vulnerable dependencies",
	"repo.has_codeowners":               "repository must have a CODEOWNERS file for code review accountability",
	"repo.sha_pinning_required":         "GitHub Actions must require SHA pinning to prevent action substitution attacks",
	"repo.default_workflow_permissions": "workflow permissions should be read-only by default",
	"repo.rulesets":                     "repository should use modern rulesets for branch protection",

	// Fork PR workflow permissions
	"repo.fork_pr_workflow_permissions.require_approval":           "workflows from fork PRs must require approval before running",
	"repo.fork_pr_workflow_permissions.send_write_tokens":          "fork PRs must not receive write tokens to prevent unauthorized changes",
	"repo.fork_pr_workflow_permissions.send_secrets_and_variables": "fork PRs must not receive secrets to prevent credential exposure",
}

// Log is the top-level SARIF object encoded in UTF-8.
// Adapted from golang.org/x/vuln/internal/sarif.
type Log struct {
	Version string `json:"version,omitempty"`
	Schema  string `json:"$schema,omitempty"`
	Runs    []Run  `json:"runs,omitempty"`
}

// Run summarizes results of a single invocation of a static analysis tool.
type Run struct {
	Tool        Tool         `json:"tool"`
	Invocations []Invocation `json:"invocations,omitempty"`
	Results     []Result     `json:"results"`
}

// Invocation represents an invocation of the tool.
type Invocation struct {
	ExecutionSuccessful bool   `json:"executionSuccessful"`
	EndTimeUTC          string `json:"endTimeUtc,omitempty"`
}

// Tool captures information about the analysis tool.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver provides details about the tool being executed.
type Driver struct {
	Name           string `json:"name,omitempty"`
	Version        string `json:"semanticVersion,omitempty"`
	InformationURI string `json:"informationUri,omitempty"`
	Rules          []Rule `json:"rules"`
}

// Rule corresponds to the static analysis rule/analyzer that produces findings.
type Rule struct {
	ID               string       `json:"id,omitempty"`
	Name             string       `json:"name,omitempty"`
	ShortDescription Description  `json:"shortDescription"`
	FullDescription  *Description `json:"fullDescription,omitempty"`
	Help             *Description `json:"help,omitempty"`
	HelpURI          string       `json:"helpUri,omitempty"`
	Properties       RuleTags     `json:"properties"`
}

// RuleTags defines properties.tags for filtering results.
type RuleTags struct {
	Tags     []string `json:"tags,omitempty"`
	Severity string   `json:"severity,omitempty"`
}

// Description is text in its raw or markdown form.
type Description struct {
	Text     string `json:"text,omitempty"`
	Markdown string `json:"markdown,omitempty"`
}

// Result is a set of findings for a rule.
//
// Kind defaults to "fail" when empty. "review" indicates the control could
// not be observed and warrants human triage — distinct from a clean failure.
type Result struct {
	RuleID    string      `json:"ruleId,omitempty"`
	RuleIndex int         `json:"ruleIndex,omitempty"`
	Kind      string      `json:"kind,omitempty"`
	Level     string      `json:"level,omitempty"`
	Message   Description `json:"message"`
	Locations []Location  `json:"locations,omitempty"`
}

// Location is a physical or logical location.
type Location struct {
	PhysicalLocation *PhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []LogicalLocation `json:"logicalLocations,omitempty"`
}

// PhysicalLocation is a path to an offending file.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

// ArtifactLocation is a path to a file.
type ArtifactLocation struct {
	URI       string `json:"uri,omitempty"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// Region is a target region within a file.
type Region struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

// LogicalLocation represents a logical location (org/repo).
type LogicalLocation struct {
	Name               string `json:"name,omitempty"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

// GenerateRepoSARIF generates a SARIF report for a specific repository.
// Only results for the specified repository are included.
func GenerateRepoSARIF(results []policy.EvaluationResult, pol *policy.CompliancePolicy, org, repo string) (*Log, error) {
	// Filter results to only include those for this repository
	repoResults := make([]policy.EvaluationResult, 0)
	for _, result := range results {
		if result.Location.Organization == org && result.Location.Repository == repo {
			repoResults = append(repoResults, result)
		}
	}

	return GenerateSARIF(repoResults, pol)
}

// GenerateOrgSARIF generates a SARIF report containing only the
// organization-level findings for the given org — results whose
// Location.Organization matches and whose Location.Repository is
// empty.
//
// The intent: upload this report to `<org>/.github` so org-wide
// findings (2FA enforcement, default member permission, security
// manager teams, etc.) surface in the same Security tab where
// per-repo findings already appear. See internal/app/delivery.go
// UploadOrgSARIF.
func GenerateOrgSARIF(results []policy.EvaluationResult, pol *policy.CompliancePolicy, org string) (*Log, error) {
	orgResults := make([]policy.EvaluationResult, 0)
	for _, result := range results {
		if result.Location.Organization == org && result.Location.Repository == "" {
			orgResults = append(orgResults, result)
		}
	}
	return GenerateSARIF(orgResults, pol)
}

// GenerateSARIF converts evaluation results and policy into SARIF v2.1.0 format.
func GenerateSARIF(results []policy.EvaluationResult, pol *policy.CompliancePolicy) (*Log, error) {
	rules, ruleIndex := buildRulesFromPolicy(pol)

	sarifResults := make([]Result, 0)
	for _, result := range results {
		if result.Outcome == compliance.OutcomePass {
			continue
		}

		var policyID string
		if len(result.AssociatedPolicyIDs) > 0 {
			policyID = result.AssociatedPolicyIDs[0]
		} else {
			policyID = result.ControlID
		}

		var (
			messageText string
			kind        string
		)
		switch result.Outcome {
		case compliance.OutcomeUnknown:
			messageText = fmt.Sprintf("Control '%s': could not evaluate — insufficient permissions or feature not available. Manual review required.", result.ControlID)
			kind = "review"
		case compliance.OutcomeSkipped:
			messageText = fmt.Sprintf("Control '%s': skipped (repository matched an exception pattern).", result.ControlID)
			kind = "notApplicable"
		default:
			messageText = fmt.Sprintf("Control '%s' failed: expected %v, got %v", result.ControlID, result.Expected, result.Actual)
		}

		// Per SARIF 2.1.0 §3.27.9: when kind is "notApplicable", level
		// SHALL be "none" or absent. A critical-severity rule matched by
		// an exception is not a finding — it's an audit-trail entry —
		// so emitting `level: "error"` would violate the spec and
		// pollute Code Scanning's severity counts.
		level := result.Severity.ToSARIFLevel()
		if kind == "notApplicable" {
			level = "none"
		}
		sarifResult := Result{
			RuleID:    policyID,
			RuleIndex: ruleIndex[policyID],
			Kind:      kind,
			Level:     level,
			Message:   Description{Text: messageText},
		}

		// Add logical location (org/repo)
		loc := LogicalLocation{
			Name: result.Location.Repository,
			Kind: "repository",
		}
		if result.Location.Repository != "" {
			loc.FullyQualifiedName = fmt.Sprintf("%s/%s", result.Location.Organization, result.Location.Repository)
		} else {
			loc.Name = result.Location.Organization
			loc.FullyQualifiedName = result.Location.Organization
			loc.Kind = "organization"
		}

		sarifResult.Locations = []Location{
			{LogicalLocations: []LogicalLocation{loc}},
		}

		sarifResults = append(sarifResults, sarifResult)
	}

	return &Log{
		Version: "2.1.0",
		Schema:  SchemaURL,
		Runs: []Run{
			{
				Tool: Tool{
					Driver: Driver{
						Name:           "ghcompliance",
						Version:        version.Version,
						InformationURI: "https://github.com/chainguard-sandbox/ghcompliance",
						Rules:          rules,
					},
				},
				Invocations: []Invocation{
					{
						ExecutionSuccessful: true,
						EndTimeUTC:          time.Now().UTC().Format(time.RFC3339),
					},
				},
				Results: sarifResults,
			},
		},
	}, nil
}

func buildRulesFromPolicy(pol *policy.CompliancePolicy) ([]Rule, map[string]int) {
	rules := make([]Rule, 0)
	ruleIndex := make(map[string]int)

	addRule := func(rule Rule) {
		ruleIndex[rule.ID] = len(rules)
		rules = append(rules, rule)
	}

	if pol.Spec.Organization != nil {
		if pol.Spec.Organization.TwoFactorRequired != nil {
			addRule(buildRuleFromBoolPolicy("org.two_factor_required", "Organization Two-Factor Authentication", pol.Spec.Organization.TwoFactorRequired))
		}
		if pol.Spec.Organization.DefaultMemberPermission != nil {
			addRule(buildRuleFromStringPolicy("org.default_member_permission", "Organization Default Member Permission", pol.Spec.Organization.DefaultMemberPermission))
		}
		if pol.Spec.Organization.SecurityManagerTeams != nil {
			addRule(buildRuleFromCountPolicy("org.security_manager_teams", "Organization Security Manager Teams", pol.Spec.Organization.SecurityManagerTeams))
		}
	}

	if pol.Spec.Repository != nil {
		if pol.Spec.Repository.SecretScanning != nil {
			addRule(buildRuleFromBoolPolicy("repo.secret_scanning", "Repository Secret Scanning", pol.Spec.Repository.SecretScanning))
		}
		if pol.Spec.Repository.PushProtection != nil {
			addRule(buildRuleFromBoolPolicy("repo.push_protection", "Repository Push Protection", pol.Spec.Repository.PushProtection))
		}
		if pol.Spec.Repository.DependabotAlerts != nil {
			addRule(buildRuleFromBoolPolicy("repo.dependabot_alerts", "Repository Dependabot Alerts", pol.Spec.Repository.DependabotAlerts))
		}
		if pol.Spec.Repository.HasCodeowners != nil {
			addRule(buildRuleFromBoolPolicy("repo.has_codeowners", "Repository CODEOWNERS File", pol.Spec.Repository.HasCodeowners))
		}
		if pol.Spec.Repository.SHAPinningRequired != nil {
			addRule(buildRuleFromBoolPolicy("repo.sha_pinning_required", "Actions SHA Pinning Required", pol.Spec.Repository.SHAPinningRequired))
		}
		if pol.Spec.Repository.DefaultWorkflowPermissions != nil {
			addRule(buildRuleFromStringPolicy("repo.default_workflow_permissions", "Default Workflow Permissions", pol.Spec.Repository.DefaultWorkflowPermissions))
		}
		if pol.Spec.Repository.ForkPRWorkflowPermissions != nil {
			if pol.Spec.Repository.ForkPRWorkflowPermissions.RequireApprovalForForkPRWorkflows != nil {
				addRule(buildRuleFromBoolPolicy("repo.fork_pr_workflow_permissions.require_approval", "Fork PR Workflow Approval Required", pol.Spec.Repository.ForkPRWorkflowPermissions.RequireApprovalForForkPRWorkflows))
			}
			if pol.Spec.Repository.ForkPRWorkflowPermissions.SendWriteTokensToWorkflows != nil {
				addRule(buildRuleFromBoolPolicy("repo.fork_pr_workflow_permissions.send_write_tokens", "Fork PR Send Write Tokens", pol.Spec.Repository.ForkPRWorkflowPermissions.SendWriteTokensToWorkflows))
			}
			if pol.Spec.Repository.ForkPRWorkflowPermissions.SendSecretsAndVariables != nil {
				addRule(buildRuleFromBoolPolicy("repo.fork_pr_workflow_permissions.send_secrets_and_variables", "Fork PR Send Secrets and Variables", pol.Spec.Repository.ForkPRWorkflowPermissions.SendSecretsAndVariables))
			}
		}
		if pol.Spec.Repository.Rulesets != nil {
			addRule(buildRuleFromCountPolicy("repo.rulesets", "Repository Rulesets", pol.Spec.Repository.Rulesets))
		}
	}

	return rules, ruleIndex
}

func getRuleDescription(id, policyMessage string) string {
	if policyMessage != "" {
		return policyMessage
	}
	if desc, ok := defaultRuleDescriptions[id]; ok {
		return desc
	}
	return id
}

func buildRuleFromBoolPolicy(id, name string, rule *policy.BoolRule) Rule {
	desc := getRuleDescription(id, rule.Message)
	return Rule{
		ID:               id,
		Name:             name,
		ShortDescription: Description{Text: desc},
		Help: &Description{
			Text:     fmt.Sprintf("%s: %s", name, desc),
			Markdown: fmt.Sprintf("**%s**\n\n%s", name, desc),
		},
		Properties: RuleTags{
			Tags:     []string{"security", "github", "compliance"},
			Severity: rule.Severity.String(),
		},
	}
}

func buildRuleFromStringPolicy(id, name string, rule *policy.StringRule) Rule {
	desc := getRuleDescription(id, rule.Message)
	return Rule{
		ID:               id,
		Name:             name,
		ShortDescription: Description{Text: desc},
		Help: &Description{
			Text:     fmt.Sprintf("%s: %s", name, desc),
			Markdown: fmt.Sprintf("**%s**\n\n%s", name, desc),
		},
		Properties: RuleTags{
			Tags:     []string{"security", "github", "compliance"},
			Severity: rule.Severity.String(),
		},
	}
}

func buildRuleFromCountPolicy(id, name string, rule *policy.CountRule) Rule {
	desc := getRuleDescription(id, rule.Message)
	return Rule{
		ID:               id,
		Name:             name,
		ShortDescription: Description{Text: desc},
		Help: &Description{
			Text:     fmt.Sprintf("%s: %s", name, desc),
			Markdown: fmt.Sprintf("**%s**\n\n%s", name, desc),
		},
		Properties: RuleTags{
			Tags:     []string{"security", "github", "compliance"},
			Severity: rule.Severity.String(),
		},
	}
}
