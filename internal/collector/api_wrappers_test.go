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

// TestTryGetRepoWorkflowPermissions tests workflow permissions retrieval with httptest.
func TestTryGetRepoWorkflowPermissions(t *testing.T) {
	tests := []struct {
		name         string
		response     *github.DefaultWorkflowPermissionOrganization
		statusCode   int
		hasError     bool
		wantPerms    *WorkflowPermissions
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "read permissions",
			response: &github.DefaultWorkflowPermissionOrganization{
				DefaultWorkflowPermissions:   github.Ptr("read"),
				CanApprovePullRequestReviews: github.Ptr(false),
			},
			statusCode: 200,
			wantPerms: &WorkflowPermissions{
				Permissions:                  "read",
				CanApprovePullRequestReviews: false,
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "write permissions with PR approval",
			response: &github.DefaultWorkflowPermissionOrganization{
				DefaultWorkflowPermissions:   github.Ptr("write"),
				CanApprovePullRequestReviews: github.Ptr(true),
			},
			statusCode: 200,
			wantPerms: &WorkflowPermissions{
				Permissions:                  "write",
				CanApprovePullRequestReviews: true,
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name:         "permission denied",
			response:     nil,
			statusCode:   403,
			hasError:     true,
			wantPerms:    nil,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.hasError {
					w.WriteHeader(tt.statusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": "error"})
					return
				}

				w.WriteHeader(tt.statusCode)
				_ = json.NewEncoder(w).Encode(tt.response)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryGetRepoWorkflowPermissions(context.Background(), client, "test", "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}

			if tt.wantPerms != nil && result != nil {
				if result.Permissions != tt.wantPerms.Permissions {
					t.Errorf("Permissions = %q, want %q", result.Permissions, tt.wantPerms.Permissions)
				}
				if result.CanApprovePullRequestReviews != tt.wantPerms.CanApprovePullRequestReviews {
					t.Errorf("CanApprovePullRequestReviews = %v, want %v", result.CanApprovePullRequestReviews, tt.wantPerms.CanApprovePullRequestReviews)
				}
			}
		})
	}
}

// TestTryGetRepoActionsPermissions tests Actions permissions retrieval with httptest.
func TestTryGetRepoActionsPermissions(t *testing.T) {
	tests := []struct {
		name         string
		response     *github.ActionsPermissionsRepository
		statusCode   int
		hasError     bool
		wantPerms    *ActionsPermissions
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "enabled with selected actions",
			response: &github.ActionsPermissionsRepository{
				Enabled:        github.Ptr(true),
				AllowedActions: github.Ptr("selected"),
			},
			statusCode: 200,
			wantPerms: &ActionsPermissions{
				Enabled:        github.Ptr(true),
				AllowedActions: github.Ptr("selected"),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "disabled actions",
			response: &github.ActionsPermissionsRepository{
				Enabled:        github.Ptr(false),
				AllowedActions: github.Ptr("none"),
			},
			statusCode: 200,
			wantPerms: &ActionsPermissions{
				Enabled:        github.Ptr(false),
				AllowedActions: github.Ptr("none"),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "sha pinning enabled",
			response: &github.ActionsPermissionsRepository{
				Enabled:            github.Ptr(true),
				AllowedActions:     github.Ptr("selected"),
				SHAPinningRequired: github.Ptr(true),
			},
			statusCode: 200,
			wantPerms: &ActionsPermissions{
				Enabled:            github.Ptr(true),
				AllowedActions:     github.Ptr("selected"),
				SHAPinningRequired: github.Ptr(true),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name:         "permission denied",
			response:     nil,
			statusCode:   403,
			hasError:     true,
			wantPerms:    nil,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.hasError {
					w.WriteHeader(tt.statusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": "error"})
					return
				}

				w.WriteHeader(tt.statusCode)
				if tt.response != nil {
					_ = json.NewEncoder(w).Encode(tt.response)
				}
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryGetRepoActionsPermissions(context.Background(), client, "test", "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}

			if tt.wantPerms != nil && result != nil {
				if !compareBoolPtr(result.Enabled, tt.wantPerms.Enabled) {
					t.Errorf("Enabled = %v, want %v", result.Enabled, tt.wantPerms.Enabled)
				}
				if !comparePtrStringWrapper(result.AllowedActions, tt.wantPerms.AllowedActions) {
					t.Errorf("AllowedActions = %v, want %v", result.AllowedActions, tt.wantPerms.AllowedActions)
				}
				if !compareBoolPtr(result.SHAPinningRequired, tt.wantPerms.SHAPinningRequired) {
					t.Errorf("SHAPinningRequired = %v, want %v", result.SHAPinningRequired, tt.wantPerms.SHAPinningRequired)
				}
			}
		})
	}
}

// TestTryGetRepoForkPRWorkflowPermissions tests fork PR workflow permissions retrieval.
func TestTryGetRepoForkPRWorkflowPermissions(t *testing.T) {
	tests := []struct {
		name         string
		response     *github.WorkflowsPermissions
		statusCode   int
		hasError     bool
		wantPerms    *ForkPRWorkflowPermissions
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "all permissions enabled",
			response: &github.WorkflowsPermissions{
				RunWorkflowsFromForkPullRequests:  github.Ptr(true),
				SendWriteTokensToWorkflows:        github.Ptr(true),
				SendSecretsAndVariables:           github.Ptr(true),
				RequireApprovalForForkPRWorkflows: github.Ptr(false),
			},
			statusCode: 200,
			wantPerms: &ForkPRWorkflowPermissions{
				RunWorkflowsFromForkPullRequests:  github.Ptr(true),
				SendWriteTokensToWorkflows:        github.Ptr(true),
				SendSecretsAndVariables:           github.Ptr(true),
				RequireApprovalForForkPRWorkflows: github.Ptr(false),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "restricted settings",
			response: &github.WorkflowsPermissions{
				RunWorkflowsFromForkPullRequests:  github.Ptr(false),
				SendWriteTokensToWorkflows:        github.Ptr(false),
				SendSecretsAndVariables:           github.Ptr(false),
				RequireApprovalForForkPRWorkflows: github.Ptr(true),
			},
			statusCode: 200,
			wantPerms: &ForkPRWorkflowPermissions{
				RunWorkflowsFromForkPullRequests:  github.Ptr(false),
				SendWriteTokensToWorkflows:        github.Ptr(false),
				SendSecretsAndVariables:           github.Ptr(false),
				RequireApprovalForForkPRWorkflows: github.Ptr(true),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name:         "permission denied",
			response:     nil,
			statusCode:   403,
			hasError:     true,
			wantPerms:    nil,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.hasError {
					w.WriteHeader(tt.statusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": "error"})
					return
				}

				w.WriteHeader(tt.statusCode)
				if tt.response != nil {
					_ = json.NewEncoder(w).Encode(tt.response)
				}
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryGetRepoForkPRWorkflowPermissions(context.Background(), client, "test", "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}

			if tt.wantPerms != nil && result != nil {
				if !compareBoolPtr(result.RunWorkflowsFromForkPullRequests, tt.wantPerms.RunWorkflowsFromForkPullRequests) {
					t.Errorf("RunWorkflowsFromForkPullRequests = %v, want %v", result.RunWorkflowsFromForkPullRequests, tt.wantPerms.RunWorkflowsFromForkPullRequests)
				}
				if !compareBoolPtr(result.SendWriteTokensToWorkflows, tt.wantPerms.SendWriteTokensToWorkflows) {
					t.Errorf("SendWriteTokensToWorkflows = %v, want %v", result.SendWriteTokensToWorkflows, tt.wantPerms.SendWriteTokensToWorkflows)
				}
				if !compareBoolPtr(result.SendSecretsAndVariables, tt.wantPerms.SendSecretsAndVariables) {
					t.Errorf("SendSecretsAndVariables = %v, want %v", result.SendSecretsAndVariables, tt.wantPerms.SendSecretsAndVariables)
				}
				if !compareBoolPtr(result.RequireApprovalForForkPRWorkflows, tt.wantPerms.RequireApprovalForForkPRWorkflows) {
					t.Errorf("RequireApprovalForForkPRWorkflows = %v, want %v", result.RequireApprovalForForkPRWorkflows, tt.wantPerms.RequireApprovalForForkPRWorkflows)
				}
			}
		})
	}
}

// TestTryCheckRepoCodeowners tests CODEOWNERS file detection across multiple paths.
func TestTryCheckRepoCodeowners(t *testing.T) {
	tests := []struct {
		name          string
		filesFound    map[string]bool // path -> exists
		wantExists    bool
		wantOK        bool
		wantWarnings  int
		expectWarning bool
	}{
		{
			name: "CODEOWNERS in .github",
			filesFound: map[string]bool{
				".github/CODEOWNERS": true,
			},
			wantExists:   true,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "CODEOWNERS in docs",
			filesFound: map[string]bool{
				".github/CODEOWNERS": false,
				"docs/CODEOWNERS":    true,
			},
			wantExists:   true,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "CODEOWNERS in root",
			filesFound: map[string]bool{
				".github/CODEOWNERS": false,
				"docs/CODEOWNERS":    false,
				"CODEOWNERS":         true,
			},
			wantExists:   true,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "no CODEOWNERS file",
			filesFound: map[string]bool{
				".github/CODEOWNERS": false,
				"docs/CODEOWNERS":    false,
				"CODEOWNERS":         false,
			},
			wantExists:   false,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "permission denied on first check",
			filesFound: map[string]bool{
				".github/CODEOWNERS": false, // Will return 403
			},
			wantExists:    false,
			wantOK:        false,
			wantWarnings:  1,
			expectWarning: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path := r.URL.Path
				// Extract the file path from the URL (e.g., /repos/test/test/contents/.github/CODEOWNERS)
				var filePath string
				if len(path) > len("/repos/test/test/contents/") {
					filePath = path[len("/repos/test/test/contents/"):]
				}

				exists, ok := tt.filesFound[filePath]
				switch {
				case ok && exists:
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(map[string]string{"content": "base64content"})
				case ok && !exists && tt.expectWarning:
					w.WriteHeader(403)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": "forbidden"})
				default:
					w.WriteHeader(404)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": "not found"})
				}
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			exists, ok := tryCheckRepoCodeowners(context.Background(), client, "test", "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if exists != tt.wantExists {
				t.Errorf("exists = %v, want %v", exists, tt.wantExists)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}
		})
	}
}

// TestTryGetRepoCodeSecurityConfiguration tests code security config retrieval.
func TestTryGetRepoCodeSecurityConfiguration(t *testing.T) {
	tests := []struct {
		name         string
		response     *github.RepositoryCodeSecurityConfiguration
		statusCode   int
		hasError     bool
		wantConfig   string
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "configuration exists",
			response: &github.RepositoryCodeSecurityConfiguration{
				Configuration: &github.CodeSecurityConfiguration{
					Name: "default-config",
				},
			},
			statusCode:   200,
			wantConfig:   "default-config",
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name:         "nil response body returns false",
			response:     nil,
			statusCode:   200,
			hasError:     false,
			wantConfig:   "",
			wantOK:       false,
			wantWarnings: 0,
		},
		{
			name: "nil Configuration field returns false",
			response: &github.RepositoryCodeSecurityConfiguration{
				Configuration: nil,
			},
			statusCode:   200,
			hasError:     false,
			wantConfig:   "",
			wantOK:       false,
			wantWarnings: 0,
		},
		{
			name:         "permission denied",
			response:     nil,
			statusCode:   403,
			hasError:     true,
			wantConfig:   "",
			wantOK:       false,
			wantWarnings: 1,
		},
		{
			name:         "not found",
			response:     nil,
			statusCode:   404,
			hasError:     true,
			wantConfig:   "",
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.hasError {
					w.WriteHeader(tt.statusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": "error"})
					return
				}

				w.WriteHeader(tt.statusCode)
				if tt.response != nil {
					_ = json.NewEncoder(w).Encode(tt.response)
				}
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			config, ok := tryGetRepoCodeSecurityConfiguration(context.Background(), client, "test", "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if config != tt.wantConfig {
				t.Errorf("config = %q, want %q", config, tt.wantConfig)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}
		})
	}
}

// TestTryCheckRepoPrivateVulnerabilityReporting tests PVR status check via raw API.
func TestTryCheckRepoPrivateVulnerabilityReporting(t *testing.T) {
	tests := []struct {
		name         string
		enabled      bool
		statusCode   int
		hasError     bool
		wantEnabled  bool
		wantOK       bool
		wantWarnings int
	}{
		{
			name:         "PVR enabled",
			enabled:      true,
			statusCode:   200,
			wantEnabled:  true,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name:         "PVR disabled",
			enabled:      false,
			statusCode:   200,
			wantEnabled:  false,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name:         "permission denied",
			statusCode:   403,
			hasError:     true,
			wantEnabled:  false,
			wantOK:       false,
			wantWarnings: 1,
		},
		{
			name:         "not found (feature not available)",
			statusCode:   404,
			hasError:     true,
			wantEnabled:  false,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.hasError {
					w.WriteHeader(tt.statusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": "error"})
					return
				}

				w.WriteHeader(tt.statusCode)
				_ = json.NewEncoder(w).Encode(map[string]bool{"enabled": tt.enabled})
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			enabled, ok := tryCheckRepoPrivateVulnerabilityReporting(context.Background(), client, "test", "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if enabled != tt.wantEnabled {
				t.Errorf("enabled = %v, want %v", enabled, tt.wantEnabled)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}
		})
	}
}

// TestTryGetRepoBranchProtection tests branch protection retrieval with complex struct extraction.
func TestTryGetRepoBranchProtection(t *testing.T) {
	tests := []struct {
		name         string
		protection   *github.Protection
		statusCode   int
		hasError     bool
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "full protection",
			protection: &github.Protection{
				RequiredPullRequestReviews: &github.PullRequestReviewsEnforcement{
					RequiredApprovingReviewCount: 2,
					DismissStaleReviews:          true,
					RequireCodeOwnerReviews:      true,
				},
				EnforceAdmins: &github.AdminEnforcement{
					Enabled: true,
				},
				RequireLinearHistory: &github.RequireLinearHistory{
					Enabled: true,
				},
				AllowForcePushes: &github.AllowForcePushes{
					Enabled: false,
				},
				AllowDeletions: &github.AllowDeletions{
					Enabled: false,
				},
				RequiredStatusChecks: &github.RequiredStatusChecks{
					Checks: &[]*github.RequiredStatusCheck{
						{Context: "ci/build"},
						{Context: "ci/test"},
					},
				},
			},
			statusCode:   200,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "minimal protection",
			protection: &github.Protection{
				RequiredPullRequestReviews: &github.PullRequestReviewsEnforcement{
					RequiredApprovingReviewCount: 1,
				},
			},
			statusCode:   200,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name:         "no protection (404)",
			protection:   nil,
			statusCode:   404,
			hasError:     true,
			wantOK:       false,
			wantWarnings: 1,
		},
		{
			name:         "permission denied",
			protection:   nil,
			statusCode:   403,
			hasError:     true,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.hasError {
					w.WriteHeader(tt.statusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": "error"})
					return
				}

				w.WriteHeader(tt.statusCode)
				_ = json.NewEncoder(w).Encode(tt.protection)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryGetRepoBranchProtection(context.Background(), client, "test", "test", "main", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}

			if tt.wantOK && result != nil {
				// Verify struct fields are populated correctly
				if tt.protection.RequiredPullRequestReviews != nil {
					if result.RequiredApprovingReviewCount == nil {
						t.Error("Expected RequiredApprovingReviewCount to be set")
					} else if *result.RequiredApprovingReviewCount != tt.protection.RequiredPullRequestReviews.RequiredApprovingReviewCount {
						t.Errorf("RequiredApprovingReviewCount = %d, want %d", *result.RequiredApprovingReviewCount, tt.protection.RequiredPullRequestReviews.RequiredApprovingReviewCount)
					}
				}
			}
		})
	}
}

// Helper functions
func compareBoolPtr(a, b *bool) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func comparePtrStringWrapper(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
