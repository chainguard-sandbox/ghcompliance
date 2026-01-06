package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/google/go-github/v80/github"
)

// TestTryListRepoRulesets tests repo-level ruleset listing with nested detail fetching.
func TestTryListRepoRulesets(t *testing.T) {
	tests := []struct {
		name              string
		summaries         []*github.RepositoryRuleset
		detailsByID       map[int64]*github.RepositoryRuleset
		detailErrors      map[int64]int // rulesetID -> statusCode for errors
		wantCount         int
		wantDetailedCount int // rulesets with full details
		wantSummaryCount  int // rulesets with summary only (detail fetch failed)
		wantOK            bool
		wantWarnings      int
	}{
		{
			name:              "no rulesets",
			summaries:         []*github.RepositoryRuleset{},
			wantCount:         0,
			wantDetailedCount: 0,
			wantSummaryCount:  0,
			wantOK:            true,
			wantWarnings:      0,
		},
		{
			name: "single ruleset with successful detail fetch",
			summaries: []*github.RepositoryRuleset{
				{
					ID:          github.Ptr(int64(1)),
					Name:        "test-ruleset",
					Enforcement: "active",
					Source:      "repo",
				},
			},
			detailsByID: map[int64]*github.RepositoryRuleset{
				1: {
					ID:          github.Ptr(int64(1)),
					Name:        "test-ruleset",
					Enforcement: "active",
					Rules: &github.RepositoryRulesetRules{
						Creation: &github.EmptyRuleParameters{},
					},
				},
			},
			wantCount:         1,
			wantDetailedCount: 1,
			wantSummaryCount:  0,
			wantOK:            true,
			wantWarnings:      0,
		},
		{
			name: "detail fetch fails - falls back to summary",
			summaries: []*github.RepositoryRuleset{
				{
					ID:          github.Ptr(int64(2)),
					Name:        "protected-ruleset",
					Enforcement: "active",
					Source:      "org",
					Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				},
			},
			detailErrors: map[int64]int{
				2: 403, // Permission denied on detail fetch
			},
			wantCount:         1,
			wantDetailedCount: 0,
			wantSummaryCount:  1, // Falls back to summary
			wantOK:            true,
			wantWarnings:      1, // Warning from failed detail fetch
		},
		{
			name: "detail fetch returns nil - falls back to summary",
			summaries: []*github.RepositoryRuleset{
				{
					ID:          github.Ptr(int64(3)),
					Name:        "nil-detail",
					Enforcement: "active",
					Source:      "repo",
				},
			},
			detailsByID: map[int64]*github.RepositoryRuleset{
				3: nil, // nil detail response
			},
			wantCount:         1,
			wantDetailedCount: 0,
			wantSummaryCount:  1,
			wantOK:            true,
			wantWarnings:      0,
		},
		{
			name: "mixed success and failure",
			summaries: []*github.RepositoryRuleset{
				{
					ID:          github.Ptr(int64(10)),
					Name:        "good",
					Enforcement: "active",
					Source:      "repo",
				},
				{
					ID:          github.Ptr(int64(11)),
					Name:        "blocked",
					Enforcement: "active",
					Source:      "org",
				},
			},
			detailsByID: map[int64]*github.RepositoryRuleset{
				10: {
					ID:          github.Ptr(int64(10)),
					Name:        "good",
					Enforcement: "active",
					Rules: &github.RepositoryRulesetRules{
						Creation: &github.EmptyRuleParameters{},
					},
				},
			},
			detailErrors: map[int64]int{
				11: 403,
			},
			wantCount:         2,
			wantDetailedCount: 1,
			wantSummaryCount:  1,
			wantOK:            true,
			wantWarnings:      1,
		},
		{
			name:         "permission denied on list",
			summaries:    nil,
			wantCount:    0,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/repos/test/test/rulesets":
					if tt.summaries == nil {
						w.WriteHeader(403)
						_ = json.NewEncoder(w).Encode(map[string]string{"message": "forbidden"})
						return
					}
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(tt.summaries)
				case len(r.URL.Path) > len("/repos/test/test/rulesets/") && r.URL.Path[:len("/repos/test/test/rulesets/")] == "/repos/test/test/rulesets/":
					// Extract ruleset ID from path
					var rulesetID int64
					_, _ = fmt.Sscanf(r.URL.Path, "/repos/test/test/rulesets/%d", &rulesetID)

					// Check if this should error
					if statusCode, shouldError := tt.detailErrors[rulesetID]; shouldError {
						w.WriteHeader(statusCode)
						_ = json.NewEncoder(w).Encode(map[string]string{"message": "error"})
						return
					}

					// Return detail (including nil if that's what's in the map)
					if detail, ok := tt.detailsByID[rulesetID]; ok {
						w.WriteHeader(200)
						if detail != nil {
							_ = json.NewEncoder(w).Encode(detail)
						}
						return
					}

					w.WriteHeader(404)
				default:
					w.WriteHeader(404)
				}
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryListRepoRulesets(context.Background(), client, "test", "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(result) != tt.wantCount {
				t.Errorf("result count = %d, want %d", len(result), tt.wantCount)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}

			if tt.wantOK {
				// Count rulesets with vs without rules
				var detailed, summary int
				for _, r := range result {
					if len(r.RuleTypes) > 0 {
						detailed++
					} else {
						summary++
					}
				}

				if detailed != tt.wantDetailedCount {
					t.Errorf("detailed rulesets = %d, want %d", detailed, tt.wantDetailedCount)
				}
				if summary != tt.wantSummaryCount {
					t.Errorf("summary rulesets = %d, want %d", summary, tt.wantSummaryCount)
				}
			}
		})
	}
}

// TestTryListOrgRepositoryRulesets tests org-level ruleset listing with nested detail fetching.
func TestTryListOrgRepositoryRulesets(t *testing.T) {
	tests := []struct {
		name              string
		summaries         []*github.RepositoryRuleset
		detailsByID       map[int64]*github.RepositoryRuleset
		detailErrors      map[int64]int
		wantCount         int
		wantDetailedCount int
		wantSummaryCount  int
		wantOK            bool
		wantWarnings      int
	}{
		{
			name:              "no rulesets",
			summaries:         []*github.RepositoryRuleset{},
			wantCount:         0,
			wantDetailedCount: 0,
			wantSummaryCount:  0,
			wantOK:            true,
			wantWarnings:      0,
		},
		{
			name: "successful detail fetch",
			summaries: []*github.RepositoryRuleset{
				{
					ID:          github.Ptr(int64(100)),
					Name:        "org-ruleset",
					Enforcement: "active",
				},
			},
			detailsByID: map[int64]*github.RepositoryRuleset{
				100: {
					ID:          github.Ptr(int64(100)),
					Name:        "org-ruleset",
					Enforcement: "active",
					Rules: &github.RepositoryRulesetRules{
						RequiredSignatures: &github.EmptyRuleParameters{},
					},
				},
			},
			wantCount:         1,
			wantDetailedCount: 1,
			wantSummaryCount:  0,
			wantOK:            true,
			wantWarnings:      0,
		},
		{
			name: "detail fetch fails - falls back to summary with Organization source",
			summaries: []*github.RepositoryRuleset{
				{
					ID:          github.Ptr(int64(101)),
					Name:        "blocked",
					Enforcement: "active",
					Target:      func() *github.RulesetTarget { t := github.RulesetTarget("branch"); return &t }(),
				},
			},
			detailErrors: map[int64]int{
				101: 403,
			},
			wantCount:         1,
			wantDetailedCount: 0,
			wantSummaryCount:  1,
			wantOK:            true,
			wantWarnings:      1,
		},
		{
			name: "detail returns nil - falls back to summary",
			summaries: []*github.RepositoryRuleset{
				{
					ID:          github.Ptr(int64(102)),
					Name:        "nil-detail",
					Enforcement: "active",
				},
			},
			detailsByID: map[int64]*github.RepositoryRuleset{
				102: nil,
			},
			wantCount:         1,
			wantDetailedCount: 0,
			wantSummaryCount:  1,
			wantOK:            true,
			wantWarnings:      0,
		},
		{
			name:         "permission denied on list",
			summaries:    nil,
			wantCount:    0,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/orgs/test/rulesets":
					if tt.summaries == nil {
						w.WriteHeader(403)
						_ = json.NewEncoder(w).Encode(map[string]string{"message": "forbidden"})
						return
					}
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(tt.summaries)
				case len(r.URL.Path) > len("/orgs/test/rulesets/") && r.URL.Path[:len("/orgs/test/rulesets/")] == "/orgs/test/rulesets/":
					var rulesetID int64
					_, _ = fmt.Sscanf(r.URL.Path, "/orgs/test/rulesets/%d", &rulesetID)

					if statusCode, shouldError := tt.detailErrors[rulesetID]; shouldError {
						w.WriteHeader(statusCode)
						_ = json.NewEncoder(w).Encode(map[string]string{"message": "error"})
						return
					}

					if detail, ok := tt.detailsByID[rulesetID]; ok {
						w.WriteHeader(200)
						if detail != nil {
							_ = json.NewEncoder(w).Encode(detail)
						}
						return
					}

					w.WriteHeader(404)
				default:
					w.WriteHeader(404)
				}
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryListOrgRepositoryRulesets(context.Background(), client, "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(result) != tt.wantCount {
				t.Errorf("result count = %d, want %d", len(result), tt.wantCount)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}

			if tt.wantOK {
				var detailed, summary int
				for _, r := range result {
					if len(r.RuleTypes) > 0 {
						detailed++
					} else {
						summary++
					}
				}

				if detailed != tt.wantDetailedCount {
					t.Errorf("detailed rulesets = %d, want %d", detailed, tt.wantDetailedCount)
				}
				if summary != tt.wantSummaryCount {
					t.Errorf("summary rulesets = %d, want %d", summary, tt.wantSummaryCount)
				}

				// Verify Organization source is set for fallback summaries
				for _, r := range result {
					if len(r.RuleTypes) == 0 && r.Source != "Organization" {
						t.Errorf("Expected Source='Organization' for summary ruleset, got %q", r.Source)
					}
				}
			}
		})
	}
}
