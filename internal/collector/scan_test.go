package collector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"

	ghclient "github.com/chainguard-sandbox/ghcompliance/pkg/github"
)

// TestScanOrg tests the complete organization scan orchestrator.
func TestScanOrg(t *testing.T) {
	tests := []struct {
		name      string
		orgData   *github.Organization
		repos     []*github.Repository
		wantError bool
	}{
		{
			name: "successful scan with multiple repos",
			orgData: &github.Organization{
				Login:                       github.Ptr("test-org"),
				DefaultRepoPermission:       github.Ptr("read"),
				TwoFactorRequirementEnabled: github.Ptr(true),
			},
			repos: []*github.Repository{
				{Name: github.Ptr("repo1"), Private: github.Ptr(false), DefaultBranch: github.Ptr("main")},
				{Name: github.Ptr("repo2"), Private: github.Ptr(true), DefaultBranch: github.Ptr("main")},
			},
			wantError: false,
		},
		{
			name: "scan with no repos",
			orgData: &github.Organization{
				Login:                       github.Ptr("empty-org"),
				DefaultRepoPermission:       github.Ptr("read"),
				TwoFactorRequirementEnabled: github.Ptr(true),
			},
			repos:     []*github.Repository{},
			wantError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(200)
				switch r.URL.Path {
				case "/rate_limit":
					rateData := map[string]any{
						"resources": map[string]any{
							"core": map[string]any{
								"limit":     5000,
								"remaining": 4500,
								"reset":     time.Now().Add(1 * time.Hour).Unix(),
							},
						},
					}
					_ = json.NewEncoder(w).Encode(rateData)
				case "/orgs/test":
					_ = json.NewEncoder(w).Encode(tt.orgData)
				case "/orgs/test/repos":
					_ = json.NewEncoder(w).Encode(tt.repos)
				case "/orgs/test/security-managers/teams":
					_ = json.NewEncoder(w).Encode([]*github.Team{})
				case "/orgs/test/actions/permissions":
					_ = json.NewEncoder(w).Encode(&github.ActionsPermissions{})
				case "/orgs/test/hooks":
					_ = json.NewEncoder(w).Encode([]*github.Hook{})
				case "/orgs/test/outside_collaborators":
					_ = json.NewEncoder(w).Encode([]*github.User{})
				case "/orgs/test/invitations":
					_ = json.NewEncoder(w).Encode([]*github.Invitation{})
				case "/orgs/test/installations":
					_ = json.NewEncoder(w).Encode(&github.OrganizationInstallations{})
				case "/orgs/test/code-security/configurations":
					_ = json.NewEncoder(w).Encode([]*github.CodeSecurityConfiguration{})
				case "/orgs/test/rulesets":
					_ = json.NewEncoder(w).Encode([]*github.RepositoryRuleset{})
				// Repo endpoints
				case "/repos/test/repo1", "/repos/test/repo2":
					_ = json.NewEncoder(w).Encode(tt.repos[0])
				case "/repos/test/repo1/actions/permissions/workflow",
					"/repos/test/repo2/actions/permissions/workflow":
					_ = json.NewEncoder(w).Encode(&github.DefaultWorkflowPermissionOrganization{})
				case "/repos/test/repo1/actions/permissions",
					"/repos/test/repo2/actions/permissions":
					_ = json.NewEncoder(w).Encode(&github.ActionsPermissionsRepository{})
				case "/repos/test/repo1/actions/permissions/workflow/fork-pull-requests",
					"/repos/test/repo2/actions/permissions/workflow/fork-pull-requests":
					_ = json.NewEncoder(w).Encode(&github.WorkflowsPermissions{})
				case "/repos/test/repo1/secret-scanning/alerts",
					"/repos/test/repo2/secret-scanning/alerts":
					_ = json.NewEncoder(w).Encode([]*github.SecretScanningAlert{})
				case "/repos/test/repo1/dependabot/alerts",
					"/repos/test/repo2/dependabot/alerts":
					_ = json.NewEncoder(w).Encode([]*github.DependabotAlert{})
				case "/repos/test/repo1/code-scanning/alerts",
					"/repos/test/repo2/code-scanning/alerts":
					_ = json.NewEncoder(w).Encode([]*github.Alert{})
				default:
					// Default 404 for any other endpoints
					w.WriteHeader(404)
				}
			}))
			defer server.Close()

			logger := clog.DefaultLogger()
			client := ghclient.NewClient("test-token", logger)
			baseURL, _ := url.Parse(server.URL + "/")
			client.BaseURL = baseURL

			result, err := ScanOrg(context.Background(), client, "test", logger)

			if tt.wantError && err == nil {
				t.Error("Expected error, got nil")
			}
			if !tt.wantError && err != nil {
				t.Errorf("Expected no error, got %v", err)
			}

			if result == nil {
				t.Fatal("Expected non-nil result")
			}

			// Verify basic structure
			if result.Organization != "test" {
				t.Errorf("Organization = %q, want %q", result.Organization, "test")
			}
			if result.OrgSettings == nil {
				t.Error("Expected OrgSettings to be set")
			}
			if result.Repositories == nil {
				t.Error("Expected Repositories map to be initialized")
			}
			if len(result.Repositories) != len(tt.repos) {
				t.Errorf("Collected %d repos, want %d", len(result.Repositories), len(tt.repos))
			}

			// Verify repo data was collected
			for _, repo := range tt.repos {
				repoName := repo.GetName()
				if _, exists := result.Repositories[repoName]; !exists {
					t.Errorf("Expected repo %q to be in results", repoName)
				}
			}
		})
	}
}

// TestScanOrgErrors tests error handling paths in ScanOrg.
func TestScanOrgErrors(t *testing.T) {
	tests := []struct {
		name          string
		failOrgGet    bool
		failRepoList  bool
		failRateLimit bool
		wantError     bool
	}{
		{
			name:       "CollectOrg error returns error",
			failOrgGet: true,
			wantError:  true,
		},
		{
			name:         "ListByOrg error returns error",
			failRepoList: true,
			wantError:    true,
		},
		{
			name:          "CheckQuota error returns error",
			failRateLimit: true,
			wantError:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/orgs/test":
					if tt.failOrgGet {
						w.WriteHeader(500)
						_ = json.NewEncoder(w).Encode(map[string]string{"message": "internal error"})
						return
					}
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(&github.Organization{
						Login: github.Ptr("test"),
					})
				case "/orgs/test/repos":
					if tt.failRepoList {
						w.WriteHeader(500)
						_ = json.NewEncoder(w).Encode(map[string]string{"message": "internal error"})
						return
					}
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.Repository{
						{Name: github.Ptr("repo1")},
					})
				case "/rate_limit":
					if tt.failRateLimit {
						w.WriteHeader(403)
						_ = json.NewEncoder(w).Encode(map[string]string{"message": "forbidden"})
						return
					}
					rateData := map[string]any{
						"resources": map[string]any{
							"core": map[string]any{
								"limit":     5000,
								"remaining": 1, // Low quota to trigger error
								"reset":     time.Now().Add(1 * time.Hour).Unix(),
							},
						},
					}
					_ = json.NewEncoder(w).Encode(rateData)
				default:
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(map[string]any{})
				}
			}))
			defer server.Close()

			logger := clog.DefaultLogger()
			client := ghclient.NewClient("test-token", logger)
			baseURL, _ := url.Parse(server.URL + "/")
			client.BaseURL = baseURL

			result, err := ScanOrg(context.Background(), client, "test", logger)

			if tt.wantError {
				if err == nil {
					t.Error("Expected error, got nil")
				}
				// Error cases may return nil or partial result - just verify error occurred
			} else {
				if err != nil {
					t.Errorf("Expected no error, got %v", err)
				}
			}
		})
	}
}
