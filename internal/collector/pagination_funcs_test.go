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
			responses: []deployKeysResponse{
				{
					Keys: []*github.Key{
						{ID: github.Ptr(int64(1))},
						{ID: github.Ptr(int64(2))},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Keys: []*github.Key{
						{ID: github.Ptr(int64(3))},
						{ID: github.Ptr(int64(4))},
					},
					StatusCode: 200,
					NextPage:   3,
				},
				{
					Keys: []*github.Key{
						{ID: github.Ptr(int64(5))},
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
						{ID: github.Ptr(int64(1))},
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
			responses: []collaboratorsResponse{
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
						{Number: github.Ptr(1)},
						{Number: github.Ptr(2)},
						{Number: github.Ptr(3)},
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
						{Number: github.Ptr(1)},
						{Number: github.Ptr(2)},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Alerts: []*github.SecretScanningAlert{
						{Number: github.Ptr(3)},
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

type secretScanningAlertsResponse struct {
	Alerts     []*github.SecretScanningAlert
	StatusCode int
	NextPage   int
	Error      string
}
