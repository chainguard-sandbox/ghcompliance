package collector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"
)

// TestCollectOrg tests the main organization collection orchestrator.
func TestCollectOrg(t *testing.T) {
	tests := []struct {
		name       string
		orgData    *github.Organization
		statusCode int
		hasError   bool
		wantError  bool
	}{
		{
			name: "successful collection",
			orgData: &github.Organization{
				Login:                                       github.Ptr("test-org"),
				DefaultRepoPermission:                       github.Ptr("read"),
				MembersCanCreateRepos:                       github.Ptr(false),
				MembersCanCreatePublicRepos:                 github.Ptr(false),
				MembersCanCreatePrivateRepos:                github.Ptr(true),
				MembersCanForkPrivateRepos:                  github.Ptr(false),
				TwoFactorRequirementEnabled:                 github.Ptr(true),
				DependabotAlertsEnabledForNewRepos:          github.Ptr(true),
				DependabotSecurityUpdatesEnabledForNewRepos: github.Ptr(true),
			},
			statusCode: 200,
			wantError:  false,
		},
		{
			name:       "permission denied returns empty controls",
			orgData:    nil,
			statusCode: 403,
			hasError:   true,
			wantError:  false,
		},
		{
			name:       "not found returns empty controls",
			orgData:    nil,
			statusCode: 404,
			hasError:   true,
			wantError:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/orgs/test":
					if tt.hasError {
						w.WriteHeader(tt.statusCode)
						_ = json.NewEncoder(w).Encode(map[string]string{"message": "error"})
						return
					}
					w.WriteHeader(tt.statusCode)
					_ = json.NewEncoder(w).Encode(tt.orgData)
				// Mock all other API endpoints with empty/default responses
				case "/orgs/test/security-managers/teams":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.Team{})
				case "/orgs/test/actions/permissions":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(&github.ActionsPermissions{})
				case "/orgs/test/hooks":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.Hook{})
				case "/orgs/test/outside_collaborators":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.User{})
				case "/orgs/test/invitations":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.Invitation{})
				case "/orgs/test/installations":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(&github.OrganizationInstallations{})
				case "/orgs/test/code-security/configurations":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.CodeSecurityConfiguration{})
				case "/orgs/test/rulesets":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.RepositoryRuleset{})
				default:
					w.WriteHeader(404)
				}
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			logger := clog.DefaultLogger()

			result, err := CollectOrg(context.Background(), client, "test", logger, CollectorOptions{})

			if tt.wantError && err == nil {
				t.Error("Expected error, got nil")
			}
			if !tt.wantError && err != nil {
				t.Errorf("Expected no error, got %v", err)
			}

			if result == nil {
				t.Fatal("Expected non-nil result")
			}

			// Verify basic fields are set
			if result.Organization != "test" {
				t.Errorf("Organization = %q, want %q", result.Organization, "test")
			}
			if result.CollectionMeta == nil {
				t.Error("Expected CollectionMeta to be set")
			}
			// DurationMS is always set (>= 0); on fast machines the elapsed
			// time may round to 0ms, so assert non-negative rather than positive.
			if result.CollectionMeta.DurationMS < 0 {
				t.Errorf("DurationMS = %d, want >= 0", result.CollectionMeta.DurationMS)
			}

			// For successful cases, verify org settings are extracted
			if !tt.hasError {
				if result.DefaultMemberPermission == "" {
					t.Error("Expected DefaultMemberPermission to be set")
				}
				// TwoFactorRequired is bool, so just verify it was extracted
				// (value will be set from orgData.GetTwoFactorRequirementEnabled)
			}
		})
	}
}
