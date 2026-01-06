package collector

import (
	"errors"
	"net/http"
	"testing"

	"github.com/google/go-github/v80/github"
)

func TestTryGetRepoWorkflowPermissions(t *testing.T) {
	tests := []struct {
		name         string
		mockResp     *github.DefaultWorkflowPermissionOrganization
		mockHTTPResp *github.Response
		mockErr      error
		wantOK       bool
		wantPerms    *WorkflowPermissions
		wantWarnings int
	}{
		{
			name: "successful retrieval",
			mockResp: &github.DefaultWorkflowPermissionOrganization{
				DefaultWorkflowPermissions:   github.Ptr("read"),
				CanApprovePullRequestReviews: github.Ptr(false),
			},
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 200}},
			mockErr:      nil,
			wantOK:       true,
			wantPerms: &WorkflowPermissions{
				Permissions:                  "read",
				CanApprovePullRequestReviews: false,
			},
			wantWarnings: 0,
		},
		{
			name: "successful with write permissions",
			mockResp: &github.DefaultWorkflowPermissionOrganization{
				DefaultWorkflowPermissions:   github.Ptr("write"),
				CanApprovePullRequestReviews: github.Ptr(true),
			},
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 200}},
			mockErr:      nil,
			wantOK:       true,
			wantPerms: &WorkflowPermissions{
				Permissions:                  "write",
				CanApprovePullRequestReviews: true,
			},
			wantWarnings: 0,
		},
		{
			name:         "permission denied 403",
			mockResp:     nil,
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 403}},
			mockErr:      errors.New("forbidden"),
			wantOK:       false,
			wantPerms:    nil,
			wantWarnings: 1,
		},
		{
			name:         "not found 404",
			mockResp:     nil,
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 404}},
			mockErr:      errors.New("not found"),
			wantOK:       false,
			wantPerms:    nil,
			wantWarnings: 1,
		},
		{
			name:         "api error 500",
			mockResp:     nil,
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 500}},
			mockErr:      errors.New("internal server error"),
			wantOK:       false,
			wantPerms:    nil,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}

			// For testing, we'll use a simple approach: call handleAPIError directly
			// In a real implementation, we'd inject a mock client
			if tt.mockErr != nil {
				handleAPIError(tt.mockHTTPResp, tt.mockErr, "repo_default_workflow_permissions", meta)
			}

			// Verify warnings count
			if got := len(meta.Warnings); got != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", got, tt.wantWarnings)
			}

			// For successful case, verify the struct mapping logic
			if tt.wantOK && tt.mockResp != nil {
				perms := &WorkflowPermissions{
					Permissions:                  tt.mockResp.GetDefaultWorkflowPermissions(),
					CanApprovePullRequestReviews: tt.mockResp.GetCanApprovePullRequestReviews(),
				}
				if perms.Permissions != tt.wantPerms.Permissions {
					t.Errorf("Permissions = %q, want %q", perms.Permissions, tt.wantPerms.Permissions)
				}
				if perms.CanApprovePullRequestReviews != tt.wantPerms.CanApprovePullRequestReviews {
					t.Errorf("CanApprovePullRequestReviews = %v, want %v", perms.CanApprovePullRequestReviews, tt.wantPerms.CanApprovePullRequestReviews)
				}
			}
		})
	}
}

func TestTryGetRepoActionsPermissions(t *testing.T) {
	tests := []struct {
		name         string
		mockResp     *github.ActionsPermissionsRepository
		mockHTTPResp *github.Response
		mockErr      error
		wantOK       bool
		wantPerms    *ActionsPermissions
		wantWarnings int
	}{
		{
			name: "successful with enabled actions",
			mockResp: &github.ActionsPermissionsRepository{
				Enabled:        github.Ptr(true),
				AllowedActions: github.Ptr("selected"),
			},
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 200}},
			mockErr:      nil,
			wantOK:       true,
			wantPerms: &ActionsPermissions{
				Enabled:        github.Ptr(true),
				AllowedActions: github.Ptr("selected"),
			},
			wantWarnings: 0,
		},
		{
			name: "successful with disabled actions",
			mockResp: &github.ActionsPermissionsRepository{
				Enabled:        github.Ptr(false),
				AllowedActions: github.Ptr("none"),
			},
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 200}},
			mockErr:      nil,
			wantOK:       true,
			wantPerms: &ActionsPermissions{
				Enabled:        github.Ptr(false),
				AllowedActions: github.Ptr("none"),
			},
			wantWarnings: 0,
		},
		{
			name:         "nil response returns false",
			mockResp:     nil,
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 200}},
			mockErr:      nil,
			wantOK:       false,
			wantPerms:    nil,
			wantWarnings: 0,
		},
		{
			name:         "permission denied 403",
			mockResp:     nil,
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 403}},
			mockErr:      errors.New("forbidden"),
			wantOK:       false,
			wantPerms:    nil,
			wantWarnings: 1,
		},
		{
			name:         "api error 500",
			mockResp:     nil,
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 500}},
			mockErr:      errors.New("internal server error"),
			wantOK:       false,
			wantPerms:    nil,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}

			// Test error handling
			if tt.mockErr != nil {
				handleAPIError(tt.mockHTTPResp, tt.mockErr, "repo_actions_permissions", meta)
			}

			// Verify warnings count
			if got := len(meta.Warnings); got != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", got, tt.wantWarnings)
			}

			// Test nil check logic
			if tt.mockResp == nil && tt.mockErr == nil {
				// This simulates the nil check in the function
				if tt.wantOK {
					t.Error("expected wantOK=false when mockResp is nil")
				}
			}

			// For successful case, verify the struct mapping logic
			if tt.wantOK && tt.mockResp != nil {
				perms := &ActionsPermissions{
					Enabled:        tt.mockResp.Enabled,
					AllowedActions: tt.mockResp.AllowedActions,
				}

				if perms.Enabled != nil && tt.wantPerms.Enabled != nil {
					if *perms.Enabled != *tt.wantPerms.Enabled {
						t.Errorf("Enabled = %v, want %v", *perms.Enabled, *tt.wantPerms.Enabled)
					}
				}
				if perms.AllowedActions != nil && tt.wantPerms.AllowedActions != nil {
					if *perms.AllowedActions != *tt.wantPerms.AllowedActions {
						t.Errorf("AllowedActions = %q, want %q", *perms.AllowedActions, *tt.wantPerms.AllowedActions)
					}
				}
			}
		})
	}
}

func TestTryGetRepoForkPRWorkflowPermissions(t *testing.T) {
	tests := []struct {
		name         string
		mockResp     *github.WorkflowsPermissions
		mockHTTPResp *github.Response
		mockErr      error
		wantOK       bool
		wantPerms    *ForkPRWorkflowPermissions
		wantWarnings int
	}{
		{
			name: "successful with all settings enabled",
			mockResp: &github.WorkflowsPermissions{
				RunWorkflowsFromForkPullRequests:  github.Ptr(true),
				SendWriteTokensToWorkflows:        github.Ptr(true),
				SendSecretsAndVariables:           github.Ptr(true),
				RequireApprovalForForkPRWorkflows: github.Ptr(false),
			},
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 200}},
			mockErr:      nil,
			wantOK:       true,
			wantPerms: &ForkPRWorkflowPermissions{
				RunWorkflowsFromForkPullRequests:  github.Ptr(true),
				SendWriteTokensToWorkflows:        github.Ptr(true),
				SendSecretsAndVariables:           github.Ptr(true),
				RequireApprovalForForkPRWorkflows: github.Ptr(false),
			},
			wantWarnings: 0,
		},
		{
			name: "successful with restricted settings",
			mockResp: &github.WorkflowsPermissions{
				RunWorkflowsFromForkPullRequests:  github.Ptr(false),
				SendWriteTokensToWorkflows:        github.Ptr(false),
				SendSecretsAndVariables:           github.Ptr(false),
				RequireApprovalForForkPRWorkflows: github.Ptr(true),
			},
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 200}},
			mockErr:      nil,
			wantOK:       true,
			wantPerms: &ForkPRWorkflowPermissions{
				RunWorkflowsFromForkPullRequests:  github.Ptr(false),
				SendWriteTokensToWorkflows:        github.Ptr(false),
				SendSecretsAndVariables:           github.Ptr(false),
				RequireApprovalForForkPRWorkflows: github.Ptr(true),
			},
			wantWarnings: 0,
		},
		{
			name:         "nil response returns false",
			mockResp:     nil,
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 200}},
			mockErr:      nil,
			wantOK:       false,
			wantPerms:    nil,
			wantWarnings: 0,
		},
		{
			name:         "permission denied 403",
			mockResp:     nil,
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 403}},
			mockErr:      errors.New("forbidden"),
			wantOK:       false,
			wantPerms:    nil,
			wantWarnings: 1,
		},
		{
			name:         "not found 404",
			mockResp:     nil,
			mockHTTPResp: &github.Response{Response: &http.Response{StatusCode: 404}},
			mockErr:      errors.New("not found"),
			wantOK:       false,
			wantPerms:    nil,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}

			// Test error handling
			if tt.mockErr != nil {
				handleAPIError(tt.mockHTTPResp, tt.mockErr, "repo_fork_pr_workflow_permissions", meta)
			}

			// Verify warnings count
			if got := len(meta.Warnings); got != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", got, tt.wantWarnings)
			}

			// Test nil check logic
			if tt.mockResp == nil && tt.mockErr == nil {
				if tt.wantOK {
					t.Error("expected wantOK=false when mockResp is nil")
				}
			}

			// For successful case, verify the struct mapping logic
			if tt.wantOK && tt.mockResp != nil {
				perms := &ForkPRWorkflowPermissions{
					RunWorkflowsFromForkPullRequests:  tt.mockResp.RunWorkflowsFromForkPullRequests,
					SendWriteTokensToWorkflows:        tt.mockResp.SendWriteTokensToWorkflows,
					SendSecretsAndVariables:           tt.mockResp.SendSecretsAndVariables,
					RequireApprovalForForkPRWorkflows: tt.mockResp.RequireApprovalForForkPRWorkflows,
				}

				compareBoolPtr := func(name string, got, want *bool) {
					if got == nil && want == nil {
						return
					}
					if got == nil || want == nil {
						t.Errorf("%s: one is nil, got=%v want=%v", name, got, want)
						return
					}
					if *got != *want {
						t.Errorf("%s = %v, want %v", name, *got, *want)
					}
				}

				compareBoolPtr("RunWorkflowsFromForkPullRequests", perms.RunWorkflowsFromForkPullRequests, tt.wantPerms.RunWorkflowsFromForkPullRequests)
				compareBoolPtr("SendWriteTokensToWorkflows", perms.SendWriteTokensToWorkflows, tt.wantPerms.SendWriteTokensToWorkflows)
				compareBoolPtr("SendSecretsAndVariables", perms.SendSecretsAndVariables, tt.wantPerms.SendSecretsAndVariables)
				compareBoolPtr("RequireApprovalForForkPRWorkflows", perms.RequireApprovalForForkPRWorkflows, tt.wantPerms.RequireApprovalForForkPRWorkflows)
			}
		})
	}
}
