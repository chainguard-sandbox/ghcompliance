package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/google/go-github/v80/github"
)

// TestTryCountOrgWebhooks tests organization webhook counting with pagination.
func TestTryCountOrgWebhooks(t *testing.T) {
	tests := []struct {
		name         string
		responses    []webhooksResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no webhooks",
			responses: []webhooksResponse{
				{Hooks: []*github.Hook{}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page",
			responses: []webhooksResponse{
				{
					Hooks: []*github.Hook{
						{ID: github.Ptr(int64(1))},
						{ID: github.Ptr(int64(2))},
						{ID: github.Ptr(int64(3))},
					},
					StatusCode: 200,
				},
			},
			wantCount:    3,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "multiple pages",
			responses: []webhooksResponse{
				{
					Hooks: []*github.Hook{
						{ID: github.Ptr(int64(1))},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Hooks: []*github.Hook{
						{ID: github.Ptr(int64(2))},
					},
					StatusCode: 200,
				},
			},
			wantCount:    2,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "permission denied",
			responses: []webhooksResponse{
				{StatusCode: 403, Error: "forbidden"},
			},
			wantCount:    0,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			currentPage := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if currentPage >= len(tt.responses) {
					w.WriteHeader(500)
					return
				}

				resp := tt.responses[currentPage]
				currentPage++

				if resp.Error != "" {
					w.WriteHeader(resp.StatusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": resp.Error})
					return
				}

				if resp.NextPage > 0 {
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/orgs/test/hooks?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Hooks)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			count, ok := tryCountOrgWebhooks(context.Background(), client, "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if count != tt.wantCount {
				t.Errorf("count = %d, want %d", count, tt.wantCount)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}
		})
	}
}

// TestTryCountOrgOutsideCollaborators tests org outside collaborator counting.
func TestTryCountOrgOutsideCollaborators(t *testing.T) {
	tests := []struct {
		name         string
		responses    []orgCollaboratorsResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no collaborators",
			responses: []orgCollaboratorsResponse{
				{Collaborators: []*github.User{}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page",
			responses: []orgCollaboratorsResponse{
				{
					Collaborators: []*github.User{
						{Login: github.Ptr("user1")},
						{Login: github.Ptr("user2")},
					},
					StatusCode: 200,
				},
			},
			wantCount:    2,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "multiple pages",
			responses: []orgCollaboratorsResponse{
				{
					Collaborators: []*github.User{
						{Login: github.Ptr("user1")},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Collaborators: []*github.User{
						{Login: github.Ptr("user2")},
						{Login: github.Ptr("user3")},
					},
					StatusCode: 200,
				},
			},
			wantCount:    3,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "permission denied",
			responses: []orgCollaboratorsResponse{
				{StatusCode: 403, Error: "forbidden"},
			},
			wantCount:    0,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			currentPage := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if currentPage >= len(tt.responses) {
					w.WriteHeader(500)
					return
				}

				resp := tt.responses[currentPage]
				currentPage++

				if resp.Error != "" {
					w.WriteHeader(resp.StatusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": resp.Error})
					return
				}

				if resp.NextPage > 0 {
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/orgs/test/outside_collaborators?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Collaborators)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			count, ok := tryCountOrgOutsideCollaborators(context.Background(), client, "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if count != tt.wantCount {
				t.Errorf("count = %d, want %d", count, tt.wantCount)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}
		})
	}
}

// TestTryListOrgOutsideCollaborators tests org outside collaborator listing with 2FA tracking.
func TestTryListOrgOutsideCollaborators(t *testing.T) {
	tests := []struct {
		name         string
		responses    []orgCollaboratorsDetailResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no collaborators",
			responses: []orgCollaboratorsDetailResponse{
				{Collaborators: []*github.User{}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page with 2FA info",
			responses: []orgCollaboratorsDetailResponse{
				{
					Collaborators: []*github.User{
						{Login: github.Ptr("user1"), RoleName: github.Ptr("admin"), TwoFactorAuthentication: github.Ptr(true)},
						{Login: github.Ptr("user2"), RoleName: github.Ptr("write"), TwoFactorAuthentication: github.Ptr(false)},
					},
					StatusCode: 200,
				},
			},
			wantCount:    2,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "multiple pages",
			responses: []orgCollaboratorsDetailResponse{
				{
					Collaborators: []*github.User{
						{Login: github.Ptr("user1"), RoleName: github.Ptr("read")},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Collaborators: []*github.User{
						{Login: github.Ptr("user2"), RoleName: github.Ptr("write")},
					},
					StatusCode: 200,
				},
			},
			wantCount:    2,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "permission denied",
			responses: []orgCollaboratorsDetailResponse{
				{StatusCode: 403, Error: "forbidden"},
			},
			wantCount:    0,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			currentPage := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if currentPage >= len(tt.responses) {
					w.WriteHeader(500)
					return
				}

				resp := tt.responses[currentPage]
				currentPage++

				if resp.Error != "" {
					w.WriteHeader(resp.StatusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": resp.Error})
					return
				}

				if resp.NextPage > 0 {
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/orgs/test/outside_collaborators?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Collaborators)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryListOrgOutsideCollaborators(context.Background(), client, "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(result) != tt.wantCount {
				t.Errorf("result count = %d, want %d", len(result), tt.wantCount)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}
		})
	}
}

// TestTryListOrgPendingInvitations tests org pending invitation listing.
func TestTryListOrgPendingInvitations(t *testing.T) {
	tests := []struct {
		name         string
		responses    []orgInvitationsResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no invitations",
			responses: []orgInvitationsResponse{
				{Invitations: []*github.Invitation{}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page with complete details",
			responses: []orgInvitationsResponse{
				{
					Invitations: []*github.Invitation{
						{
							Role:      github.Ptr("member"),
							Login:     github.Ptr("invitee1"),
							Email:     github.Ptr("invitee1@example.com"),
							Inviter:   &github.User{Login: github.Ptr("admin1")},
							CreatedAt: &github.Timestamp{Time: mustParseTimeOrg("2024-01-01T00:00:00Z")},
						},
					},
					StatusCode: 200,
				},
			},
			wantCount:    1,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "multiple pages with partial fields",
			responses: []orgInvitationsResponse{
				{
					Invitations: []*github.Invitation{
						{
							Role:      github.Ptr("billing_manager"),
							Login:     github.Ptr("user1"),
							CreatedAt: &github.Timestamp{Time: mustParseTimeOrg("2024-01-01T00:00:00Z")},
							// No email, no inviter
						},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Invitations: []*github.Invitation{
						{
							Role:      github.Ptr("member"),
							Email:     github.Ptr("user2@example.com"),
							Inviter:   &github.User{Login: github.Ptr("admin2")},
							CreatedAt: &github.Timestamp{Time: mustParseTimeOrg("2024-01-02T00:00:00Z")},
							// No login
						},
					},
					StatusCode: 200,
				},
			},
			wantCount:    2,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "permission denied",
			responses: []orgInvitationsResponse{
				{StatusCode: 403, Error: "forbidden"},
			},
			wantCount:    0,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			currentPage := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if currentPage >= len(tt.responses) {
					w.WriteHeader(500)
					return
				}

				resp := tt.responses[currentPage]
				currentPage++

				if resp.Error != "" {
					w.WriteHeader(resp.StatusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": resp.Error})
					return
				}

				if resp.NextPage > 0 {
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/orgs/test/invitations?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Invitations)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryListOrgPendingInvitations(context.Background(), client, "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(result) != tt.wantCount {
				t.Errorf("result count = %d, want %d", len(result), tt.wantCount)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}
		})
	}
}

// Helper types for org mock responses
type webhooksResponse struct {
	Hooks      []*github.Hook
	StatusCode int
	NextPage   int
	Error      string
}

type orgCollaboratorsResponse struct {
	Collaborators []*github.User
	StatusCode    int
	NextPage      int
	Error         string
}

type orgCollaboratorsDetailResponse struct {
	Collaborators []*github.User
	StatusCode    int
	NextPage      int
	Error         string
}

type orgInvitationsResponse struct {
	Invitations []*github.Invitation
	StatusCode  int
	NextPage    int
	Error       string
}

// TestTryListOrgGitHubApps tests listing GitHub App installations.
func TestTryListOrgGitHubApps(t *testing.T) {
	tests := []struct {
		name         string
		responses    []orgInstallationsResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no installations",
			responses: []orgInstallationsResponse{
				{Installations: &github.OrganizationInstallations{Installations: []*github.Installation{}}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page with apps",
			responses: []orgInstallationsResponse{
				{
					Installations: &github.OrganizationInstallations{
						Installations: []*github.Installation{
							{AppSlug: github.Ptr("github-actions")},
							{AppSlug: github.Ptr("dependabot")},
						},
					},
					StatusCode: 200,
				},
			},
			wantCount:    2,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "installation without app slug",
			responses: []orgInstallationsResponse{
				{
					Installations: &github.OrganizationInstallations{
						Installations: []*github.Installation{
							{AppSlug: github.Ptr("app1")},
							{AppSlug: nil}, // No slug
						},
					},
					StatusCode: 200,
				},
			},
			wantCount:    1, // Only one with slug
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "multiple pages",
			responses: []orgInstallationsResponse{
				{
					Installations: &github.OrganizationInstallations{
						Installations: []*github.Installation{
							{AppSlug: github.Ptr("app1")},
						},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Installations: &github.OrganizationInstallations{
						Installations: []*github.Installation{
							{AppSlug: github.Ptr("app2")},
						},
					},
					StatusCode: 200,
				},
			},
			wantCount:    2,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "permission denied",
			responses: []orgInstallationsResponse{
				{StatusCode: 403, Error: "forbidden"},
			},
			wantCount:    0,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			currentPage := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if currentPage >= len(tt.responses) {
					w.WriteHeader(500)
					return
				}

				resp := tt.responses[currentPage]
				currentPage++

				if resp.Error != "" {
					w.WriteHeader(resp.StatusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": resp.Error})
					return
				}

				if resp.NextPage > 0 {
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/orgs/test/installations?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Installations)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryListOrgGitHubApps(context.Background(), client, "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(result) != tt.wantCount {
				t.Errorf("result count = %d, want %d", len(result), tt.wantCount)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}
		})
	}
}

// Additional helper types
type orgInstallationsResponse struct {
	Installations *github.OrganizationInstallations
	StatusCode    int
	NextPage      int
	Error         string
}

// TestTryListOrgSecurityManagerTeams tests listing security manager teams.
func TestTryListOrgSecurityManagerTeams(t *testing.T) {
	tests := []struct {
		name         string
		teams        []*github.Team
		statusCode   int
		hasError     bool
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name:         "no teams",
			teams:        []*github.Team{},
			statusCode:   200,
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "multiple teams",
			teams: []*github.Team{
				{Name: github.Ptr("Security")},
				{Name: github.Ptr("Compliance")},
				{Name: github.Ptr("Audit")},
			},
			statusCode:   200,
			wantCount:    3,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name:         "permission denied",
			teams:        nil,
			statusCode:   403,
			hasError:     true,
			wantCount:    0,
			wantOK:       false,
			wantWarnings: 1,
		},
		{
			name:         "not found",
			teams:        nil,
			statusCode:   404,
			hasError:     true,
			wantCount:    0,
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
				_ = json.NewEncoder(w).Encode(tt.teams)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryListOrgSecurityManagerTeams(context.Background(), client, "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(result) != tt.wantCount {
				t.Errorf("result count = %d, want %d", len(result), tt.wantCount)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}
		})
	}
}

// TestTryGetOrgActionsPermissions tests org-level Actions permissions retrieval.
func TestTryGetOrgActionsPermissions(t *testing.T) {
	tests := []struct {
		name         string
		perms        *github.ActionsPermissions
		statusCode   int
		hasError     bool
		wantPerms    *OrgActionsPermissions
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "enabled with selected repos",
			perms: &github.ActionsPermissions{
				EnabledRepositories: github.Ptr("selected"),
				AllowedActions:      github.Ptr("selected"),
			},
			statusCode: 200,
			wantPerms: &OrgActionsPermissions{
				EnabledRepositories: github.Ptr("selected"),
				AllowedActions:      github.Ptr("selected"),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "enabled for all repos",
			perms: &github.ActionsPermissions{
				EnabledRepositories: github.Ptr("all"),
				AllowedActions:      github.Ptr("all"),
			},
			statusCode: 200,
			wantPerms: &OrgActionsPermissions{
				EnabledRepositories: github.Ptr("all"),
				AllowedActions:      github.Ptr("all"),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name:         "permission denied",
			perms:        nil,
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
				if tt.perms != nil {
					_ = json.NewEncoder(w).Encode(tt.perms)
				}
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryGetOrgActionsPermissions(context.Background(), client, "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}

			if tt.wantPerms != nil && result != nil {
				if !comparePtrString(result.EnabledRepositories, tt.wantPerms.EnabledRepositories) {
					t.Errorf("EnabledRepositories = %v, want %v", result.EnabledRepositories, tt.wantPerms.EnabledRepositories)
				}
				if !comparePtrString(result.AllowedActions, tt.wantPerms.AllowedActions) {
					t.Errorf("AllowedActions = %v, want %v", result.AllowedActions, tt.wantPerms.AllowedActions)
				}
			}
		})
	}
}

// Helper to compare string pointers
func comparePtrString(a, b *string) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

// TestTryListOrgCodeSecurityConfigurations tests code security config listing with cursor pagination.
func TestTryListOrgCodeSecurityConfigurations(t *testing.T) {
	tests := []struct {
		name         string
		responses    []codeSecurityConfigsResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no configurations",
			responses: []codeSecurityConfigsResponse{
				{Configs: []*github.CodeSecurityConfiguration{}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single config with all security features",
			responses: []codeSecurityConfigsResponse{
				{
					Configs: []*github.CodeSecurityConfiguration{
						{
							Name:                          "full-security",
							Description:                   "Complete security configuration",
							TargetType:                    github.Ptr("all"),
							Enforcement:                   github.Ptr("enforced"),
							SecretScanning:                github.Ptr("enabled"),
							SecretScanningPushProtection:  github.Ptr("enabled"),
							DependabotAlerts:              github.Ptr("enabled"),
							DependabotSecurityUpdates:     github.Ptr("enabled"),
							CodeScanningDefaultSetup:      github.Ptr("enabled"),
							PrivateVulnerabilityReporting: github.Ptr("enabled"),
						},
					},
					StatusCode: 200,
				},
			},
			wantCount:    1,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "config with partial features (some nil)",
			responses: []codeSecurityConfigsResponse{
				{
					Configs: []*github.CodeSecurityConfiguration{
						{
							Name:             "partial",
							Description:      "Partial config",
							SecretScanning:   github.Ptr("enabled"),
							DependabotAlerts: github.Ptr("enabled"),
							// Other fields nil
						},
					},
					StatusCode: 200,
				},
			},
			wantCount:    1,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "permission denied",
			responses: []codeSecurityConfigsResponse{
				{StatusCode: 403, Error: "forbidden"},
			},
			wantCount:    0,
			wantOK:       false,
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			currentPage := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if currentPage >= len(tt.responses) {
					w.WriteHeader(500)
					return
				}

				resp := tt.responses[currentPage]
				currentPage++

				if resp.Error != "" {
					w.WriteHeader(resp.StatusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{"message": resp.Error})
					return
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Configs)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryListOrgCodeSecurityConfigurations(context.Background(), client, "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(result) != tt.wantCount {
				t.Errorf("result count = %d, want %d", len(result), tt.wantCount)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}
		})
	}
}

type codeSecurityConfigsResponse struct {
	Configs    []*github.CodeSecurityConfiguration
	StatusCode int
	After      string
	Error      string
}

// Helper function for org tests
func mustParseTimeOrg(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}
