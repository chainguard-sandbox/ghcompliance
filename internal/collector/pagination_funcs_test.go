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

// TestTryCountRepoDeployKeys tests the deploy keys counting with pagination.
func TestTryCountRepoDeployKeys(t *testing.T) {
	tests := []struct {
		name         string
		responses    []deployKeysResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no deploy keys",
			responses: []deployKeysResponse{
				{Keys: []*github.Key{}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page with keys",
			responses: []deployKeysResponse{
				{
					Keys: []*github.Key{
						{ID: new(int64(1))},
						{ID: new(int64(2))},
						{ID: new(int64(3))},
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
			responses: []deployKeysResponse{
				{
					Keys: []*github.Key{
						{ID: new(int64(1))},
						{ID: new(int64(2))},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Keys: []*github.Key{
						{ID: new(int64(3))},
						{ID: new(int64(4))},
					},
					StatusCode: 200,
					NextPage:   3,
				},
				{
					Keys: []*github.Key{
						{ID: new(int64(5))},
					},
					StatusCode: 200,
				},
			},
			wantCount:    5,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "permission denied",
			responses: []deployKeysResponse{
				{StatusCode: 403, Error: "forbidden"},
			},
			wantCount:    0,
			wantOK:       false,
			wantWarnings: 1,
		},
		{
			name: "error on second page",
			responses: []deployKeysResponse{
				{
					Keys: []*github.Key{
						{ID: new(int64(1))},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{StatusCode: 500, Error: "internal error"},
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
					t.Errorf("Unexpected request for page %d", currentPage+1)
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
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/repos/test/test/keys?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Keys)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			count, ok := tryCountRepoDeployKeys(context.Background(), client, "test", "test", meta)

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

// TestTryCountRepoOutsideCollaborators tests outside collaborators counting with pagination.
func TestTryCountRepoOutsideCollaborators(t *testing.T) {
	tests := []struct {
		name         string
		responses    []collaboratorsResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no collaborators",
			responses: []collaboratorsResponse{
				{Collaborators: []*github.User{}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page",
			responses: []collaboratorsResponse{
				{
					Collaborators: []*github.User{
						{Login: new("user1")},
						{Login: new("user2")},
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
			responses: []collaboratorsResponse{
				{
					Collaborators: []*github.User{
						{Login: new("user1")},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Collaborators: []*github.User{
						{Login: new("user2")},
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
			responses: []collaboratorsResponse{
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
				// Verify affiliation parameter
				if r.URL.Query().Get("affiliation") != "outside" {
					t.Errorf("Expected affiliation=outside, got %s", r.URL.Query().Get("affiliation"))
				}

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
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/repos/test/test/collaborators?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Collaborators)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			count, ok := tryCountRepoOutsideCollaborators(context.Background(), client, "test", "test", meta)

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

// TestTryCountRepoSecretScanningAlerts tests secret scanning alert counting.
func TestTryCountRepoSecretScanningAlerts(t *testing.T) {
	tests := []struct {
		name         string
		responses    []secretScanningAlertsResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no alerts",
			responses: []secretScanningAlertsResponse{
				{Alerts: []*github.SecretScanningAlert{}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page with alerts",
			responses: []secretScanningAlertsResponse{
				{
					Alerts: []*github.SecretScanningAlert{
						{Number: new(1)},
						{Number: new(2)},
						{Number: new(3)},
					},
					StatusCode: 200,
				},
			},
			wantCount:    3,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "pagination across multiple pages",
			responses: []secretScanningAlertsResponse{
				{
					Alerts: []*github.SecretScanningAlert{
						{Number: new(1)},
						{Number: new(2)},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Alerts: []*github.SecretScanningAlert{
						{Number: new(3)},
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
			responses: []secretScanningAlertsResponse{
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
				// Verify state parameter
				if r.URL.Query().Get("state") != "open" {
					t.Errorf("Expected state=open, got %s", r.URL.Query().Get("state"))
				}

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
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/repos/test/test/secret-scanning/alerts?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Alerts)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryCountRepoSecretScanningAlerts(context.Background(), client, "test", "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			var count int
			if result != nil {
				count = result.Open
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

// TestTryListRepoOutsideCollaborators tests listing outside collaborators with details.
func TestTryListRepoOutsideCollaborators(t *testing.T) {
	tests := []struct {
		name         string
		responses    []collaboratorsDetailResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "empty list",
			responses: []collaboratorsDetailResponse{
				{Collaborators: []*github.User{}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page with details",
			responses: []collaboratorsDetailResponse{
				{
					Collaborators: []*github.User{
						{Login: new("user1"), RoleName: new("admin")},
						{Login: new("user2"), RoleName: new("write")},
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
			responses: []collaboratorsDetailResponse{
				{
					Collaborators: []*github.User{
						{Login: new("user1"), RoleName: new("read")},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Collaborators: []*github.User{
						{Login: new("user2"), RoleName: new("write")},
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
			responses: []collaboratorsDetailResponse{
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
				if r.URL.Query().Get("affiliation") != "outside" {
					t.Errorf("Expected affiliation=outside, got %s", r.URL.Query().Get("affiliation"))
				}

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
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/repos/test/test/collaborators?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Collaborators)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryListRepoOutsideCollaborators(context.Background(), client, "test", "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(result) != tt.wantCount {
				t.Errorf("result count = %d, want %d", len(result), tt.wantCount)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}

			// Verify details are populated correctly
			if tt.wantOK && tt.wantCount > 0 {
				if result[0].Login == "" {
					t.Error("Expected Login to be populated")
				}
				if result[0].Permission == "" {
					t.Error("Expected Permission to be populated")
				}
			}
		})
	}
}

// TestTryListRepoPendingInvitations tests listing pending invitations with details.
func TestTryListRepoPendingInvitations(t *testing.T) {
	tests := []struct {
		name         string
		responses    []invitationsResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no invitations",
			responses: []invitationsResponse{
				{Invitations: []*github.RepositoryInvitation{}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page with complete details",
			responses: []invitationsResponse{
				{
					Invitations: []*github.RepositoryInvitation{
						{
							Permissions: new("write"),
							CreatedAt:   &github.Timestamp{Time: mustParseTime("2024-01-01T00:00:00Z")},
							Invitee:     &github.User{Login: new("invitee1"), Email: new("invitee1@example.com")},
							Inviter:     &github.User{Login: new("inviter1")},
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
			name: "multiple pages with partial details",
			responses: []invitationsResponse{
				{
					Invitations: []*github.RepositoryInvitation{
						{
							Permissions: new("read"),
							CreatedAt:   &github.Timestamp{Time: mustParseTime("2024-01-01T00:00:00Z")},
							Invitee:     &github.User{Login: new("user1")},
							// No inviter
						},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Invitations: []*github.RepositoryInvitation{
						{
							Permissions: new("admin"),
							CreatedAt:   &github.Timestamp{Time: mustParseTime("2024-01-02T00:00:00Z")},
							// No invitee
							Inviter: &github.User{Login: new("inviter2")},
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
			responses: []invitationsResponse{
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
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/repos/test/test/invitations?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Invitations)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryListRepoPendingInvitations(context.Background(), client, "test", "test", meta)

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

// TestTryCountRepoDirectCollaborators tests direct collaborator counting.
func TestTryCountRepoDirectCollaborators(t *testing.T) {
	tests := []struct {
		name         string
		responses    []collaboratorsResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no collaborators",
			responses: []collaboratorsResponse{
				{Collaborators: []*github.User{}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page",
			responses: []collaboratorsResponse{
				{
					Collaborators: []*github.User{
						{Login: new("user1")},
						{Login: new("user2")},
						{Login: new("user3")},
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
			responses: []collaboratorsResponse{
				{
					Collaborators: []*github.User{
						{Login: new("user1")},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Collaborators: []*github.User{
						{Login: new("user2")},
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
			responses: []collaboratorsResponse{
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
				// Verify affiliation parameter
				if r.URL.Query().Get("affiliation") != "direct" {
					t.Errorf("Expected affiliation=direct, got %s", r.URL.Query().Get("affiliation"))
				}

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
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/repos/test/test/collaborators?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Collaborators)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			count, ok := tryCountRepoDirectCollaborators(context.Background(), client, "test", "test", meta)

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

// Helper types for mock responses
type deployKeysResponse struct {
	Keys       []*github.Key
	StatusCode int
	NextPage   int
	Error      string
}

type collaboratorsResponse struct {
	Collaborators []*github.User
	StatusCode    int
	NextPage      int
	Error         string
}

type collaboratorsDetailResponse struct {
	Collaborators []*github.User
	StatusCode    int
	NextPage      int
	Error         string
}

type invitationsResponse struct {
	Invitations []*github.RepositoryInvitation
	StatusCode  int
	NextPage    int
	Error       string
}

type secretScanningAlertsResponse struct {
	Alerts     []*github.SecretScanningAlert
	StatusCode int
	NextPage   int
	Error      string
}

// TestTryListRepoTeamPermissions tests listing team permissions.
func TestTryListRepoTeamPermissions(t *testing.T) {
	tests := []struct {
		name         string
		responses    []teamsResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no teams",
			responses: []teamsResponse{
				{Teams: []*github.Team{}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page with teams",
			responses: []teamsResponse{
				{
					Teams: []*github.Team{
						{Name: new("Engineering"), Permission: new("admin")},
						{Name: new("Security"), Permission: new("write")},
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
			responses: []teamsResponse{
				{
					Teams: []*github.Team{
						{Name: new("Team1"), Permission: new("read")},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Teams: []*github.Team{
						{Name: new("Team2"), Permission: new("write")},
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
			responses: []teamsResponse{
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
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/repos/test/test/teams?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Teams)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryListRepoTeamPermissions(context.Background(), client, "test", "test", meta)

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

// TestTryListRepoEnvironments tests listing deployment environments with complex protection details.
func TestTryListRepoEnvironments(t *testing.T) {
	tests := []struct {
		name         string
		responses    []environmentsResponse
		wantCount    int
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no environments",
			responses: []environmentsResponse{
				{Environments: &github.EnvResponse{Environments: []*github.Environment{}}, StatusCode: 200},
			},
			wantCount:    0,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "environment with required reviewers",
			responses: []environmentsResponse{
				{
					Environments: &github.EnvResponse{
						Environments: []*github.Environment{
							{
								Name:      new("production"),
								WaitTimer: new(30),
								ProtectionRules: []*github.ProtectionRule{
									{
										Type: new("required_reviewers"),
										Reviewers: []*github.RequiredReviewer{
											{Type: new("User")},
											{Type: new("User")},
										},
									},
								},
							},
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
			name: "environment with prevent_self_review on required_reviewers",
			responses: []environmentsResponse{
				{
					Environments: &github.EnvResponse{
						Environments: []*github.Environment{
							{
								Name: new("staging"),
								ProtectionRules: []*github.ProtectionRule{
									{
										Type:              new("required_reviewers"),
										PreventSelfReview: new(true),
										Reviewers:         []*github.RequiredReviewer{{Type: new("User")}},
									},
								},
							},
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
			name: "environment with prevent_self_review on wait_timer rule",
			responses: []environmentsResponse{
				{
					Environments: &github.EnvResponse{
						Environments: []*github.Environment{
							{
								Name: new("production"),
								ProtectionRules: []*github.ProtectionRule{
									{
										Type:              new("wait_timer"),
										PreventSelfReview: new(true),
										WaitTimer:         new(30),
									},
								},
							},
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
			name: "environment with protected_branches policy",
			responses: []environmentsResponse{
				{
					Environments: &github.EnvResponse{
						Environments: []*github.Environment{
							{
								Name: new("prod"),
								DeploymentBranchPolicy: &github.BranchPolicy{
									ProtectedBranches: new(true),
								},
							},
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
			name: "environment with custom branch policy",
			responses: []environmentsResponse{
				{
					Environments: &github.EnvResponse{
						Environments: []*github.Environment{
							{
								Name: new("dev"),
								DeploymentBranchPolicy: &github.BranchPolicy{
									CustomBranchPolicies: new(true),
								},
							},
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
			name: "environment with all branches policy",
			responses: []environmentsResponse{
				{
					Environments: &github.EnvResponse{
						Environments: []*github.Environment{
							{
								Name: new("test"),
								DeploymentBranchPolicy: &github.BranchPolicy{
									ProtectedBranches:    new(false),
									CustomBranchPolicies: new(false),
								},
							},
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
			name: "multiple pages",
			responses: []environmentsResponse{
				{
					Environments: &github.EnvResponse{
						Environments: []*github.Environment{
							{Name: new("env1")},
						},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Environments: &github.EnvResponse{
						Environments: []*github.Environment{
							{Name: new("env2")},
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
			responses: []environmentsResponse{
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
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/repos/test/test/environments?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Environments)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryListRepoEnvironments(context.Background(), client, "test", "test", meta)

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

// Additional helper types for new tests
type teamsResponse struct {
	Teams      []*github.Team
	StatusCode int
	NextPage   int
	Error      string
}

type environmentsResponse struct {
	Environments *github.EnvResponse
	StatusCode   int
	NextPage     int
	Error        string
}

// Helper function to parse time strings for tests
func mustParseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}
