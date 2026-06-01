// The SARIF struct types in this file are adapted from
// golang.org/x/vuln/internal/sarif, used under the following terms:
//
// Copyright 2009 The Go Authors.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
//   - Redistributions of source code must retain the above copyright notice,
//     this list of conditions and the following disclaimer.
//   - Redistributions in binary form must reproduce the above copyright
//     notice, this list of conditions and the following disclaimer in the
//     documentation and/or other materials provided with the distribution.
//   - Neither the name of Google LLC nor the names of its contributors may be
//     used to endorse or promote products derived from this software without
//     specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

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
//
//nolint:gosec // G101 false positive: SARIF rule-ID→description map, contains no credentials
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
	ExecutionSuccessful bool                  `json:"executionSuccessful"`
	EndTimeUTC          string                `json:"endTimeUtc,omitempty"`
	Properties          *InvocationProperties `json:"properties,omitempty"`
}

// InvocationProperties carries ghcompliance-specific invocation metadata.
// It is emitted only when there is something noteworthy to record (e.g. an
// incomplete scan).
type InvocationProperties struct {
	ScanStatus string `json:"scan_status,omitempty"`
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
// The intent: emit org-scope findings (2FA enforcement, default member
// permission, security manager teams, etc.) separately so they can be
// uploaded to `<org>/.github` and surface in the same Security tab where
// per-repo findings appear, e.g. via a github/codeql-action/upload-sarif
// step targeting that repo.
func GenerateOrgSARIF(results []policy.EvaluationResult, pol *policy.CompliancePolicy, org string) (*Log, error) {
	orgResults := make([]policy.EvaluationResult, 0)
	for _, result := range results {
		if result.Location.Organization == org && result.Location.Repository == "" {
			orgResults = append(orgResults, result)
		}
	}
	return GenerateSARIF(orgResults, pol)
}

// GenerateSARIF converts evaluation results and policy into SARIF v2.1.0
// format, assuming a complete scan. Use GenerateSARIFWithStatus to record a
// partial or failed collection.
func GenerateSARIF(results []policy.EvaluationResult, pol *policy.CompliancePolicy) (*Log, error) {
	return GenerateSARIFWithStatus(results, pol, "complete")
}

// GenerateSARIFWithStatus is like GenerateSARIF but records collection
// completeness (collector spec §4.2). A scanStatus other than "complete"
// (or empty) sets the invocation's executionSuccessful to false and records
// scan_status as an invocation property, so downstream tools can flag that
// the report does not reflect a fully observed scan.
func GenerateSARIFWithStatus(results []policy.EvaluationResult, pol *policy.CompliancePolicy, scanStatus string) (*Log, error) {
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
			messageText = fmt.Sprintf("Control '%s': skipped (matched an exception pattern).", result.ControlID)
			kind = "notApplicable"
		default:
			// Use the human-readable rule description as the primary message;
			// append observed vs expected values as diagnostic detail.
			// Keyed by the prefixed policy ID (e.g. "org.two_factor_required"),
			// not the bare ControlID, which would never match the map.
			if desc, ok := defaultRuleDescriptions[policyID]; ok {
				messageText = fmt.Sprintf("%s (expected %v, found %v)", desc, result.Expected, result.Actual)
			} else {
				messageText = fmt.Sprintf("Control '%s' failed: expected %v, found %v", result.ControlID, result.Expected, result.Actual)
			}
		}

		// Per SARIF 2.1.0 §3.27.9: when kind is "notApplicable" OR
		// "review", level SHALL be "none" or absent. A critical-severity
		// rule that was either exempted (notApplicable) or unobservable
		// (review) is not a finding — it's an audit-trail entry — so
		// emitting `level: "error"` would violate the spec and pollute
		// Code Scanning's severity counts.
		level := result.Severity.ToSARIFLevel()
		if kind == "notApplicable" || kind == "review" {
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

	complete := scanStatus == "" || scanStatus == "complete"
	invocation := Invocation{
		ExecutionSuccessful: complete,
		EndTimeUTC:          time.Now().UTC().Format(time.RFC3339),
	}
	if !complete {
		invocation.Properties = &InvocationProperties{ScanStatus: scanStatus}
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
				Invocations: []Invocation{invocation},
				Results:     sarifResults,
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
		o := pol.Spec.Organization
		if o.TwoFactorRequired != nil {
			addRule(buildRuleFromBoolPolicy("org.two_factor_required", "Organization Two-Factor Authentication", o.TwoFactorRequired))
		}
		if o.DefaultMemberPermission != nil {
			addRule(buildRuleFromStringPolicy("org.default_member_permission", "Organization Default Member Permission", o.DefaultMemberPermission))
		}
		if o.MemberCanCreateRepos != nil {
			addRule(buildRuleFromBoolPolicy("org.member_can_create_repos", "Members May Create Repos", o.MemberCanCreateRepos))
		}
		if o.MemberCanForkPrivateRepos != nil {
			addRule(buildRuleFromBoolPolicy("org.member_can_fork_private_repos", "Members May Fork Private Repos", o.MemberCanForkPrivateRepos))
		}
		if o.SecurityManagerTeams != nil {
			addRule(buildRuleFromCountPolicy("org.security_manager_teams", "Organization Security Manager Teams", o.SecurityManagerTeams))
		}
		if o.SecretScanningEnabledForNewRepos != nil {
			addRule(buildRuleFromBoolPolicy("org.secret_scanning_enabled_for_new_repos", "Org Secret Scanning Default for New Repos", o.SecretScanningEnabledForNewRepos))
		}
		if o.SecretScanningPushProtectionEnabledForNewRepos != nil {
			addRule(buildRuleFromBoolPolicy("org.secret_scanning_push_protection_enabled_for_new_repos", "Org Push Protection Default for New Repos", o.SecretScanningPushProtectionEnabledForNewRepos))
		}
		if o.DependabotAlertsEnabledForNewRepos != nil {
			addRule(buildRuleFromBoolPolicy("org.dependabot_alerts_enabled_for_new_repos", "Org Dependabot Alerts Default for New Repos", o.DependabotAlertsEnabledForNewRepos))
		}
		if o.DependabotSecurityUpdatesEnabledForNewRepos != nil {
			addRule(buildRuleFromBoolPolicy("org.dependabot_security_updates_enabled_for_new_repos", "Org Dependabot Security Updates Default for New Repos", o.DependabotSecurityUpdatesEnabledForNewRepos))
		}
		if o.DependencyGraphEnabledForNewRepos != nil {
			addRule(buildRuleFromBoolPolicy("org.dependency_graph_enabled_for_new_repos", "Org Dependency Graph Default for New Repos", o.DependencyGraphEnabledForNewRepos))
		}
		if o.AdvancedSecurityEnabledForNewRepos != nil {
			addRule(buildRuleFromBoolPolicy("org.advanced_security_enabled_for_new_repos", "Org Advanced Security Default for New Repos", o.AdvancedSecurityEnabledForNewRepos))
		}
		if o.WebCommitSignoffRequired != nil {
			addRule(buildRuleFromBoolPolicy("org.web_commit_signoff_required", "Org Web Commit Signoff Required", o.WebCommitSignoffRequired))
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
		if pol.Spec.Repository.AdvancedSecurity != nil {
			addRule(buildRuleFromBoolPolicy("repo.advanced_security", "Repository Advanced Security", pol.Spec.Repository.AdvancedSecurity))
		}
		if pol.Spec.Repository.WebCommitSignoff != nil {
			addRule(buildRuleFromBoolPolicy("repo.web_commit_signoff", "Repository Web Commit Signoff Required", pol.Spec.Repository.WebCommitSignoff))
		}
		if bp := pol.Spec.Repository.BranchProtection; bp != nil {
			if bp.RequiredApprovingReviewCount != nil {
				addRule(buildRuleFromCountPolicy("repo.branch_protection.required_approving_review_count", "Branch Protection: Required Approving Reviews", bp.RequiredApprovingReviewCount))
			}
			if bp.RequireCodeOwnerReviews != nil {
				addRule(buildRuleFromBoolPolicy("repo.branch_protection.require_code_owner_reviews", "Branch Protection: Require Code Owner Reviews", bp.RequireCodeOwnerReviews))
			}
			if bp.DismissStaleReviews != nil {
				addRule(buildRuleFromBoolPolicy("repo.branch_protection.dismiss_stale_reviews", "Branch Protection: Dismiss Stale Reviews", bp.DismissStaleReviews))
			}
			if bp.EnforceAdmins != nil {
				addRule(buildRuleFromBoolPolicy("repo.branch_protection.enforce_admins", "Branch Protection: Enforce Admins", bp.EnforceAdmins))
			}
			if bp.RequireLinearHistory != nil {
				addRule(buildRuleFromBoolPolicy("repo.branch_protection.require_linear_history", "Branch Protection: Require Linear History", bp.RequireLinearHistory))
			}
			if bp.AllowForcePushes != nil {
				addRule(buildRuleFromBoolPolicy("repo.branch_protection.allow_force_pushes", "Branch Protection: Allow Force Pushes", bp.AllowForcePushes))
			}
			if bp.AllowDeletions != nil {
				addRule(buildRuleFromBoolPolicy("repo.branch_protection.allow_deletions", "Branch Protection: Allow Deletions", bp.AllowDeletions))
			}
		}
		// Alert-threshold rules. AlertThreshold and DependabotAlertThreshold
		// have the same shape as the count rules above for SARIF purposes:
		// a single ID with a severity. Build a synthetic shim so the
		// existing buildRuleFromCountPolicy can reuse.
		if a := pol.Spec.Repository.Alerts; a != nil {
			if a.SecretScanning != nil {
				addRule(buildRuleFromAlertThreshold("repo.alerts.secret_scanning", "Repository Secret-Scanning Alert Threshold", a.SecretScanning))
			}
			if d := a.Dependabot; d != nil {
				if d.MaxOpenCritical != nil {
					addRule(buildRuleFromDependabotThreshold("repo.alerts.dependabot.critical", "Repository Dependabot Critical Alert Threshold", d))
				}
				if d.MaxOpenHigh != nil {
					addRule(buildRuleFromDependabotThreshold("repo.alerts.dependabot.high", "Repository Dependabot High Alert Threshold", d))
				}
				if d.MaxOpenMedium != nil {
					addRule(buildRuleFromDependabotThreshold("repo.alerts.dependabot.medium", "Repository Dependabot Medium Alert Threshold", d))
				}
				if d.MaxOpenLow != nil {
					addRule(buildRuleFromDependabotThreshold("repo.alerts.dependabot.low", "Repository Dependabot Low Alert Threshold", d))
				}
			}
		}
	}

	return rules, ruleIndex
}

// buildRuleFromAlertThreshold builds a SARIF rule for an AlertThreshold.
// AlertThreshold doesn't share BoolRule/StringRule/CountRule's shape but
// SARIF only needs a name, description, and severity tag.
func buildRuleFromAlertThreshold(id, name string, rule *policy.AlertThreshold) Rule {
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

// buildRuleFromDependabotThreshold builds a SARIF rule for one tier of
// a DependabotAlertThreshold. The same threshold object backs four
// SARIF rule IDs (critical/high/medium/low) so the caller passes the
// per-tier id and name.
func buildRuleFromDependabotThreshold(id, name string, rule *policy.DependabotAlertThreshold) Rule {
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
