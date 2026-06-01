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

// TestCollectRepo tests the main repository collection orchestrator.
func TestCollectRepo(t *testing.T) {
	tests := []struct {
		name       string
		repoData   *github.Repository
		statusCode int
		hasError   bool
		wantError  bool
	}{
		{
			name: "successful collection with admin access",
			repoData: &github.Repository{
				Name:          github.Ptr("test-repo"),
				Private:       github.Ptr(false),
				Visibility:    github.Ptr("public"),
				Archived:      github.Ptr(false),
				Disabled:      github.Ptr(false),
				DefaultBranch: github.Ptr("main"),
				Permissions:   map[string]bool{"admin": true, "push": true, "pull": true},
				SecurityAndAnalysis: &github.SecurityAndAnalysis{
					SecretScanning: &github.SecretScanning{
						Status: github.Ptr("enabled"),
					},
				},
			},
			statusCode: 200,
			wantError:  false,
		},
		{
			name: "successful collection without admin access",
			repoData: &github.Repository{
				Name:          github.Ptr("test-repo"),
				Private:       github.Ptr(true),
				DefaultBranch: github.Ptr("main"),
				Permissions:   map[string]bool{"push": true, "pull": true},
			},
			statusCode: 200,
			wantError:  false,
		},
		{
			name:       "permission denied returns empty controls",
			repoData:   nil,
			statusCode: 403,
			hasError:   true,
			wantError:  false, // Function returns nil error with empty controls
		},
		{
			name:       "not found returns empty controls",
			repoData:   nil,
			statusCode: 404,
			hasError:   true,
			wantError:  false, // Function returns nil error with empty controls
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/repos/test/test":
					if tt.hasError {
						w.WriteHeader(tt.statusCode)
						_ = json.NewEncoder(w).Encode(map[string]string{"message": "error"})
						return
					}
					w.WriteHeader(tt.statusCode)
					_ = json.NewEncoder(w).Encode(tt.repoData)
				// Mock all other API endpoints with empty responses
				case "/repos/test/test/private-vulnerability-reporting":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(map[string]bool{"enabled": false})
				case "/orgs/test/repos/test/code-security-configuration":
					w.WriteHeader(404)
				case "/repos/test/test/rulesets":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.RepositoryRuleset{})
				case "/repos/test/test/branches/main/protection":
					w.WriteHeader(404)
				case "/repos/test/test/contents/.github/CODEOWNERS",
					"/repos/test/test/contents/docs/CODEOWNERS",
					"/repos/test/test/contents/CODEOWNERS":
					w.WriteHeader(404)
				case "/repos/test/test/environments":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(&github.EnvResponse{Environments: []*github.Environment{}})
				case "/repos/test/test/actions/permissions/workflow":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(&github.DefaultWorkflowPermissionOrganization{
						DefaultWorkflowPermissions: github.Ptr("read"),
					})
				case "/repos/test/test/actions/permissions":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(&github.ActionsPermissionsRepository{
						Enabled: github.Ptr(true),
					})
				case "/repos/test/test/actions/permissions/workflow/fork-pull-requests":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode(&github.WorkflowsPermissions{})
				case "/repos/test/test/keys":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.Key{})
				case "/repos/test/test/collaborators":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.User{})
				case "/repos/test/test/invitations":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.RepositoryInvitation{})
				case "/repos/test/test/teams":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.Team{})
				case "/repos/test/test/secret-scanning/alerts":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.SecretScanningAlert{})
				case "/repos/test/test/dependabot/alerts":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.DependabotAlert{})
				case "/repos/test/test/code-scanning/alerts":
					w.WriteHeader(200)
					_ = json.NewEncoder(w).Encode([]*github.Alert{})
				default:
					w.WriteHeader(404)
				}
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			logger := clog.DefaultLogger()

			result, err := CollectRepo(context.Background(), client, "test", "test", logger, CollectorOptions{})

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
			if result.Repository != "test" {
				t.Errorf("Repository = %q, want %q", result.Repository, "test")
			}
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
		})
	}
}

// TestCollectRepo_APICallCount pins the exact number of HTTP round-trips made
// by CollectRepo for the baseline scenario: public repo, full admin access,
// zero rulesets, single page on every list endpoint, sensitive=false.
//
// If this count changes after a code change, update the comment on
// MaxAPICallsPerRepo in pkg/github/ratelimit.go accordingly.
func TestCollectRepo_APICallCount(t *testing.T) {
	repoData := &github.Repository{
		Name:          github.Ptr("test-repo"),
		Private:       github.Ptr(false),
		Visibility:    github.Ptr("public"),
		DefaultBranch: github.Ptr("main"),
		Permissions:   map[string]bool{"admin": true, "push": true, "pull": true},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/test/test":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(repoData)
		case "/repos/test/test/private-vulnerability-reporting":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(map[string]bool{"enabled": false})
		case "/orgs/test/repos/test/code-security-configuration":
			w.WriteHeader(404)
		case "/repos/test/test/rulesets":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode([]*github.RepositoryRuleset{})
		case "/repos/test/test/branches/main/protection":
			w.WriteHeader(404)
		case "/repos/test/test/contents/.github/CODEOWNERS",
			"/repos/test/test/contents/docs/CODEOWNERS",
			"/repos/test/test/contents/CODEOWNERS":
			w.WriteHeader(404)
		case "/repos/test/test/environments":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(&github.EnvResponse{Environments: []*github.Environment{}})
		case "/repos/test/test/actions/permissions/workflow":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(&github.DefaultWorkflowPermissionOrganization{
				DefaultWorkflowPermissions: github.Ptr("read"),
			})
		case "/repos/test/test/actions/permissions":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(&github.ActionsPermissionsRepository{
				Enabled: github.Ptr(true),
			})
		case "/repos/test/test/actions/permissions/workflow/fork-pull-requests":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(&github.WorkflowsPermissions{})
		case "/repos/test/test/keys":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode([]*github.Key{})
		case "/repos/test/test/collaborators":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode([]*github.User{})
		case "/repos/test/test/teams":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode([]*github.Team{})
		case "/repos/test/test/secret-scanning/alerts":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode([]*github.SecretScanningAlert{}) //nolint:gosec // G117: test mock, not a real secret
		case "/repos/test/test/dependabot/alerts":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode([]*github.DependabotAlert{})
		case "/repos/test/test/code-scanning/alerts":
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode([]*github.Alert{})
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()

	client := github.NewClient(nil)
	client.BaseURL, _ = url.Parse(server.URL + "/")

	result, err := CollectRepo(context.Background(), client, "test", "test", clog.DefaultLogger(), CollectorOptions{})
	if err != nil {
		t.Fatalf("CollectRepo returned unexpected error: %v", err)
	}

	got := result.CollectionMeta.APICallsCount
	t.Logf("CollectRepo made %d API calls (baseline: public, admin, 0 rulesets, no pagination, sensitive=false)", got)

	// Pinned baseline. If it changes, update the comment on
	// MaxAPICallsPerRepo in pkg/github/ratelimit.go.
	const wantCalls = 19
	if got != wantCalls {
		t.Errorf("APICallsCount = %d, want %d", got, wantCalls)
	}
}
