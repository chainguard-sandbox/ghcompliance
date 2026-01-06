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
				_ = json.NewEncoder(w).Encode(tt.response)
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
