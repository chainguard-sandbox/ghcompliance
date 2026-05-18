package collector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/google/go-github/v80/github"
)

// TestCollectActionsSettings tests the Actions settings orchestration function.
func TestCollectActionsSettings(t *testing.T) {
	tests := []struct {
		name              string
		wantWorkflowPerms bool
		wantActionsPerms  bool
		wantForkPRPerms   bool
	}{
		{
			name:              "all permissions retrieved successfully",
			wantWorkflowPerms: true,
			wantActionsPerms:  true,
			wantForkPRPerms:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(200)
				switch r.URL.Path {
				case "/repos/test/test/actions/permissions/workflow":
					_ = json.NewEncoder(w).Encode(&github.DefaultWorkflowPermissionOrganization{
						DefaultWorkflowPermissions:   github.Ptr("read"),
						CanApprovePullRequestReviews: github.Ptr(false),
					})
				case "/repos/test/test/actions/permissions":
					_ = json.NewEncoder(w).Encode(&github.ActionsPermissionsRepository{
						Enabled:        github.Ptr(true),
						AllowedActions: github.Ptr("selected"),
					})
				case "/repos/test/test/actions/permissions/workflow/fork-pull-requests":
					_ = json.NewEncoder(w).Encode(&github.WorkflowsPermissions{
						RunWorkflowsFromForkPullRequests: github.Ptr(false),
					})
				default:
					w.WriteHeader(404)
				}
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			controls := &RepoControls{
				CollectionMeta: &CollectionMetadata{Warnings: []CollectionWarning{}},
			}

			collectActionsSettings(context.Background(), client, "test", "test", controls)

			if tt.wantWorkflowPerms && controls.DefaultWorkflowPermissions == nil {
				t.Error("Expected DefaultWorkflowPermissions to be set")
			}
			if tt.wantActionsPerms && controls.ActionsPermissions == nil {
				t.Error("Expected ActionsPermissions to be set")
			}
			if tt.wantForkPRPerms && controls.ForkPRWorkflowPermissions == nil {
				t.Error("Expected ForkPRWorkflowPermissions to be set")
			}
		})
	}
}

// TestCollectAccessControls tests the access controls orchestration function.
func TestCollectAccessControls(t *testing.T) {
	tests := []struct {
		name     string
		hasAdmin bool
		wantData bool
	}{
		{
			name:     "admin access - collects all data",
			hasAdmin: true,
			wantData: true,
		},
		{
			name:     "no admin access - skips collection",
			hasAdmin: false,
			wantData: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requestCount := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requestCount++
				w.WriteHeader(200)
				// Return empty arrays for all list/count endpoints
				switch r.URL.Path {
				case "/repos/test/test/keys":
					_ = json.NewEncoder(w).Encode([]*github.Key{})
				case "/repos/test/test/collaborators":
					_ = json.NewEncoder(w).Encode([]*github.User{})
				case "/repos/test/test/invitations":
					_ = json.NewEncoder(w).Encode([]*github.RepositoryInvitation{})
				case "/repos/test/test/teams":
					_ = json.NewEncoder(w).Encode([]*github.Team{})
				default:
					w.WriteHeader(404)
				}
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			controls := &RepoControls{
				CollectionMeta: &CollectionMetadata{Warnings: []CollectionWarning{}},
			}

			collectAccessControls(context.Background(), client, "test", "test", tt.hasAdmin, false, controls)

			if tt.wantData {
				// Should have made API calls
				if requestCount == 0 {
					t.Error("Expected API calls with admin access")
				}
				// Check that fields are populated
				if controls.DeployKeysCount == nil {
					t.Error("Expected DeployKeysCount to be set")
				}
			} else {
				// Should not have made any API calls
				if requestCount > 0 {
					t.Errorf("Expected no API calls without admin access, got %d", requestCount)
				}
				// Check that fields are not populated
				if controls.DeployKeysCount != nil {
					t.Error("Expected DeployKeysCount to be nil without admin access")
				}
			}
		})
	}
}

// TestCollectAlerts tests the alerts collection orchestration function.
func TestCollectAlerts(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		switch r.URL.Path {
		case "/repos/test/test/secret-scanning/alerts":
			_ = json.NewEncoder(w).Encode([]*github.SecretScanningAlert{})
		case "/repos/test/test/dependabot/alerts":
			_ = json.NewEncoder(w).Encode([]*github.DependabotAlert{})
		case "/repos/test/test/code-scanning/alerts":
			_ = json.NewEncoder(w).Encode([]*github.Alert{})
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()

	client := github.NewClient(nil)
	client.BaseURL, _ = url.Parse(server.URL + "/")

	controls := &RepoControls{
		CollectionMeta: &CollectionMetadata{Warnings: []CollectionWarning{}},
	}

	collectAlerts(context.Background(), client, "test", "test", controls)

	if controls.SecretScanningAlerts == nil {
		t.Error("Expected SecretScanningAlerts to be set")
	}
	if controls.DependabotAlerts == nil {
		t.Error("Expected DependabotAlerts to be set")
	}
	if controls.CodeScanningAlerts == nil {
		t.Error("Expected CodeScanningAlerts to be set")
	}
}

// TestCollectSecurityFeatures tests the security features orchestration function.
func TestCollectSecurityFeatures(t *testing.T) {
	tests := []struct {
		name    string
		private bool
	}{
		{
			name:    "public repo collects PVR",
			private: false,
		},
		{
			name:    "private repo skips PVR",
			private: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pvrCalled := false
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/repos/test/test/private-vulnerability-reporting":
					pvrCalled = true
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(map[string]bool{"enabled": true})
				case "/orgs/test/repos/test/code-security-configuration":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(&github.RepositoryCodeSecurityConfiguration{
						Configuration: &github.CodeSecurityConfiguration{Name: "default"},
					})
				case "/repos/test/test/rulesets":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.RepositoryRuleset{})
				case "/repos/test/test/branches/main/protection":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(&github.Protection{})
				case "/repos/test/test/contents/.github/CODEOWNERS":
					w.WriteHeader(404)
				case "/repos/test/test/contents/docs/CODEOWNERS":
					w.WriteHeader(404)
				case "/repos/test/test/contents/CODEOWNERS":
					w.WriteHeader(404)
				case "/repos/test/test/environments":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(&github.EnvResponse{Environments: []*github.Environment{}})
				default:
					w.WriteHeader(404)
				}
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			repoData := &github.Repository{
				Private:       github.Ptr(tt.private),
				DefaultBranch: github.Ptr("main"),
			}

			controls := &RepoControls{
				CollectionMeta: &CollectionMetadata{Warnings: []CollectionWarning{}},
			}

			collectSecurityFeatures(context.Background(), client, "test", "test", repoData, controls)

			// Verify PVR is only called for public repos
			if !tt.private && !pvrCalled {
				t.Error("Expected PVR to be called for public repo")
			}
			if tt.private && pvrCalled {
				t.Error("Expected PVR to be skipped for private repo")
			}

			// Function should complete successfully
			// (Not all API calls may succeed with mocks, but the function should run)
			if controls.CollectionMeta == nil {
				t.Error("Expected CollectionMeta to be initialized")
			}
		})
	}
}
