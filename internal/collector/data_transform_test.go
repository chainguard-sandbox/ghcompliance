package collector

import (
	"testing"

	"github.com/google/go-github/v80/github"
)

func TestGetTarget(t *testing.T) {
	tests := []struct {
		name   string
		target *github.RulesetTarget
		want   string
	}{
		{
			name:   "nil target returns empty string",
			target: nil,
			want:   "",
		},
		{
			name:   "branch target",
			target: func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
			want:   "branch",
		},
		{
			name:   "tag target",
			target: func() *github.RulesetTarget { t := github.RulesetTarget("tag"); return &t }(),
			want:   "tag",
		},
		{
			name:   "push target",
			target: func() *github.RulesetTarget { t := github.RulesetTarget("push"); return &t }(),
			want:   "push",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getTarget(tt.target)
			if got != tt.want {
				t.Errorf("getTarget() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExtractRulesetDetails(t *testing.T) {
	tests := []struct {
		name   string
		rs     *github.RepositoryRuleset
		source string
		want   Ruleset
	}{
		{
			name: "basic ruleset without rules",
			rs: &github.RepositoryRuleset{
				ID:          github.Ptr(int64(123)),
				Name:        "test-ruleset",
				Enforcement: "active",
				Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				Rules:       nil,
			},
			source: "org",
			want: Ruleset{
				ID:          123,
				Name:        "test-ruleset",
				Enforcement: "active",
				Target:      "branch",
				Source:      "org",
			},
		},
		{
			name: "ruleset with creation rule",
			rs: &github.RepositoryRuleset{
				ID:          github.Ptr(int64(456)),
				Name:        "protect-main",
				Enforcement: "active",
				Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				Rules: &github.RepositoryRulesetRules{
					Creation: &github.EmptyRuleParameters{},
				},
			},
			source: "repo",
			want: Ruleset{
				ID:          456,
				Name:        "protect-main",
				Enforcement: "active",
				Target:      "branch",
				Source:      "repo",
				RuleTypes:   []string{"creation"},
			},
		},
		{
			name: "ruleset with multiple basic rules",
			rs: &github.RepositoryRuleset{
				ID:          github.Ptr(int64(789)),
				Name:        "full-protection",
				Enforcement: "active",
				Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				Rules: &github.RepositoryRulesetRules{
					Creation:              &github.EmptyRuleParameters{},
					Update:                &github.UpdateRuleParameters{},
					Deletion:              &github.EmptyRuleParameters{},
					RequiredLinearHistory: &github.EmptyRuleParameters{},
					RequiredSignatures:    &github.EmptyRuleParameters{},
					NonFastForward:        &github.EmptyRuleParameters{},
				},
			},
			source: "org",
			want: Ruleset{
				ID:          789,
				Name:        "full-protection",
				Enforcement: "active",
				Target:      "branch",
				Source:      "org",
				RuleTypes:   []string{"creation", "update", "deletion", "required_linear_history", "required_signatures", "non_fast_forward"},
			},
		},
		{
			name: "ruleset with branch name pattern",
			rs: &github.RepositoryRuleset{
				ID:          github.Ptr(int64(111)),
				Name:        "branch-pattern",
				Enforcement: "active",
				Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				Rules: &github.RepositoryRulesetRules{
					BranchNamePattern: &github.PatternRuleParameters{
						Operator: "starts_with",
						Pattern:  "feature/",
					},
				},
			},
			source: "repo",
			want: Ruleset{
				ID:                 111,
				Name:               "branch-pattern",
				Enforcement:        "active",
				Target:             "branch",
				Source:             "repo",
				RuleTypes:          []string{"branch_name_pattern"},
				BranchNamePatterns: []string{"starts_with", "feature/"},
			},
		},
		{
			name: "ruleset with tag name pattern",
			rs: &github.RepositoryRuleset{
				ID:          github.Ptr(int64(222)),
				Name:        "tag-pattern",
				Enforcement: "active",
				Target:      func() *github.RulesetTarget { t := github.RulesetTarget("tag"); return &t }(),
				Rules: &github.RepositoryRulesetRules{
					TagNamePattern: &github.PatternRuleParameters{
						Operator: "regex",
						Pattern:  "v[0-9]+\\.[0-9]+\\.[0-9]+",
					},
				},
			},
			source: "org",
			want: Ruleset{
				ID:              222,
				Name:            "tag-pattern",
				Enforcement:     "active",
				Target:          "tag",
				Source:          "org",
				RuleTypes:       []string{"tag_name_pattern"},
				TagNamePatterns: []string{"regex", "v[0-9]+\\.[0-9]+\\.[0-9]+"},
			},
		},
		{
			name: "ruleset with pull request reviews",
			rs: &github.RepositoryRuleset{
				ID:          github.Ptr(int64(333)),
				Name:        "require-reviews",
				Enforcement: "active",
				Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				Rules: &github.RepositoryRulesetRules{
					PullRequest: &github.PullRequestRuleParameters{
						RequiredApprovingReviewCount: 2,
					},
				},
			},
			source: "repo",
			want: Ruleset{
				ID:                           333,
				Name:                         "require-reviews",
				Enforcement:                  "active",
				Target:                       "branch",
				Source:                       "repo",
				RuleTypes:                    []string{"pull_request"},
				RequiredApprovingReviewCount: github.Ptr(2),
			},
		},
		{
			name: "ruleset with status checks",
			rs: &github.RepositoryRuleset{
				ID:          github.Ptr(int64(444)),
				Name:        "status-checks",
				Enforcement: "active",
				Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				Rules: &github.RepositoryRulesetRules{
					RequiredStatusChecks: &github.RequiredStatusChecksRuleParameters{
						RequiredStatusChecks: []*github.RuleStatusCheck{
							{Context: "ci/build"},
							{Context: "ci/test"},
							{Context: "security/scan"},
						},
					},
				},
			},
			source: "org",
			want: Ruleset{
				ID:                   444,
				Name:                 "status-checks",
				Enforcement:          "active",
				Target:               "branch",
				Source:               "org",
				RuleTypes:            []string{"required_status_checks"},
				RequiredStatusChecks: []string{"ci/build", "ci/test", "security/scan"},
			},
		},
		{
			name: "ruleset with required workflows",
			rs: &github.RepositoryRuleset{
				ID:          github.Ptr(int64(555)),
				Name:        "workflow-gates",
				Enforcement: "active",
				Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				Rules: &github.RepositoryRulesetRules{
					Workflows: &github.WorkflowsRuleParameters{
						Workflows: []*github.RuleWorkflow{
							{Path: ".github/workflows/security.yml"},
							{Path: ".github/workflows/compliance.yml"},
						},
					},
				},
			},
			source: "repo",
			want: Ruleset{
				ID:                555,
				Name:              "workflow-gates",
				Enforcement:       "active",
				Target:            "branch",
				Source:            "repo",
				RuleTypes:         []string{"workflows"},
				RequiredWorkflows: []string{".github/workflows/security.yml", ".github/workflows/compliance.yml"},
			},
		},
		{
			name: "comprehensive ruleset with all features",
			rs: &github.RepositoryRuleset{
				ID:          github.Ptr(int64(999)),
				Name:        "comprehensive",
				Enforcement: "active",
				Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				Rules: &github.RepositoryRulesetRules{
					Creation:           &github.EmptyRuleParameters{},
					Update:             &github.UpdateRuleParameters{},
					RequiredSignatures: &github.EmptyRuleParameters{},
					BranchNamePattern: &github.PatternRuleParameters{
						Operator: "starts_with",
						Pattern:  "main",
					},
					PullRequest: &github.PullRequestRuleParameters{
						RequiredApprovingReviewCount: 1,
					},
					RequiredStatusChecks: &github.RequiredStatusChecksRuleParameters{
						RequiredStatusChecks: []*github.RuleStatusCheck{
							{Context: "ci/build"},
						},
					},
					Workflows: &github.WorkflowsRuleParameters{
						Workflows: []*github.RuleWorkflow{
							{Path: ".github/workflows/test.yml"},
						},
					},
				},
			},
			source: "org",
			want: Ruleset{
				ID:                           999,
				Name:                         "comprehensive",
				Enforcement:                  "active",
				Target:                       "branch",
				Source:                       "org",
				RuleTypes:                    []string{"creation", "update", "required_signatures", "branch_name_pattern", "pull_request", "required_status_checks", "workflows"},
				BranchNamePatterns:           []string{"starts_with", "main"},
				RequiredApprovingReviewCount: github.Ptr(1),
				RequiredStatusChecks:         []string{"ci/build"},
				RequiredWorkflows:            []string{".github/workflows/test.yml"},
			},
		},
		{
			name: "ruleset with empty pattern strings",
			rs: &github.RepositoryRuleset{
				ID:          github.Ptr(int64(666)),
				Name:        "empty-patterns",
				Enforcement: "active",
				Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				Rules: &github.RepositoryRulesetRules{
					BranchNamePattern: &github.PatternRuleParameters{
						Operator: "starts_with",
						Pattern:  "", // Empty pattern should only include operator
					},
				},
			},
			source: "repo",
			want: Ruleset{
				ID:                 666,
				Name:               "empty-patterns",
				Enforcement:        "active",
				Target:             "branch",
				Source:             "repo",
				RuleTypes:          []string{"branch_name_pattern"},
				BranchNamePatterns: []string{"starts_with"}, // Only operator, no pattern
			},
		},
		{
			name: "ruleset with zero review count is not included",
			rs: &github.RepositoryRuleset{
				ID:          github.Ptr(int64(777)),
				Name:        "zero-reviews",
				Enforcement: "active",
				Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				Rules: &github.RepositoryRulesetRules{
					PullRequest: &github.PullRequestRuleParameters{
						RequiredApprovingReviewCount: 0, // Zero should not be included
					},
				},
			},
			source: "repo",
			want: Ruleset{
				ID:          777,
				Name:        "zero-reviews",
				Enforcement: "active",
				Target:      "branch",
				Source:      "repo",
				RuleTypes:   []string{"pull_request"},
				// RequiredApprovingReviewCount should be nil since count is 0
			},
		},
		{
			name: "ruleset with empty context in status checks",
			rs: &github.RepositoryRuleset{
				ID:          github.Ptr(int64(888)),
				Name:        "empty-context",
				Enforcement: "active",
				Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				Rules: &github.RepositoryRulesetRules{
					RequiredStatusChecks: &github.RequiredStatusChecksRuleParameters{
						RequiredStatusChecks: []*github.RuleStatusCheck{
							{Context: "ci/build"},
							{Context: ""}, // Empty context should be skipped
							{Context: "ci/test"},
						},
					},
				},
			},
			source: "org",
			want: Ruleset{
				ID:                   888,
				Name:                 "empty-context",
				Enforcement:          "active",
				Target:               "branch",
				Source:               "org",
				RuleTypes:            []string{"required_status_checks"},
				RequiredStatusChecks: []string{"ci/build", "ci/test"}, // Empty context skipped
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractRulesetDetails(tt.rs, tt.source)

			// Compare basic fields
			if got.ID != tt.want.ID {
				t.Errorf("ID = %d, want %d", got.ID, tt.want.ID)
			}
			if got.Name != tt.want.Name {
				t.Errorf("Name = %q, want %q", got.Name, tt.want.Name)
			}
			if got.Enforcement != tt.want.Enforcement {
				t.Errorf("Enforcement = %q, want %q", got.Enforcement, tt.want.Enforcement)
			}
			if got.Target != tt.want.Target {
				t.Errorf("Target = %q, want %q", got.Target, tt.want.Target)
			}
			if got.Source != tt.want.Source {
				t.Errorf("Source = %q, want %q", got.Source, tt.want.Source)
			}

			// Compare slices
			if !compareStringSlices(got.RuleTypes, tt.want.RuleTypes) {
				t.Errorf("RuleTypes = %v, want %v", got.RuleTypes, tt.want.RuleTypes)
			}
			if !compareStringSlices(got.BranchNamePatterns, tt.want.BranchNamePatterns) {
				t.Errorf("BranchNamePatterns = %v, want %v", got.BranchNamePatterns, tt.want.BranchNamePatterns)
			}
			if !compareStringSlices(got.TagNamePatterns, tt.want.TagNamePatterns) {
				t.Errorf("TagNamePatterns = %v, want %v", got.TagNamePatterns, tt.want.TagNamePatterns)
			}
			if !compareStringSlices(got.RequiredStatusChecks, tt.want.RequiredStatusChecks) {
				t.Errorf("RequiredStatusChecks = %v, want %v", got.RequiredStatusChecks, tt.want.RequiredStatusChecks)
			}
			if !compareStringSlices(got.RequiredWorkflows, tt.want.RequiredWorkflows) {
				t.Errorf("RequiredWorkflows = %v, want %v", got.RequiredWorkflows, tt.want.RequiredWorkflows)
			}

			// Compare pointer fields
			if !compareIntPtr(got.RequiredApprovingReviewCount, tt.want.RequiredApprovingReviewCount) {
				t.Errorf("RequiredApprovingReviewCount = %v, want %v", got.RequiredApprovingReviewCount, tt.want.RequiredApprovingReviewCount)
			}
		})
	}
}

// Helper functions for test comparisons
func compareIntPtr(a, b *int) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func compareStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true // Both nil or empty are considered equal
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
