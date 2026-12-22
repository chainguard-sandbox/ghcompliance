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

// TestTryCountRepoDependabotAlerts tests Dependabot alert counting with severity tracking.
func TestTryCountRepoDependabotAlerts(t *testing.T) {
	tests := []struct {
		name         string
		responses    []dependabotAlertsResponse
		wantCount    int
		wantSeverity *DependabotAlertSeverity
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no alerts",
			responses: []dependabotAlertsResponse{
				{Alerts: []*github.DependabotAlert{}, StatusCode: 200},
			},
			wantCount:    0,
			wantSeverity: nil,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "single page with mixed severities",
			responses: []dependabotAlertsResponse{
				{
					Alerts: []*github.DependabotAlert{
						{SecurityAdvisory: &github.DependabotSecurityAdvisory{Severity: new("critical")}},
						{SecurityAdvisory: &github.DependabotSecurityAdvisory{Severity: new("high")}},
						{SecurityAdvisory: &github.DependabotSecurityAdvisory{Severity: new("medium")}},
						{SecurityAdvisory: &github.DependabotSecurityAdvisory{Severity: new("low")}},
					},
					StatusCode: 200,
				},
			},
			wantCount: 4,
			wantSeverity: &DependabotAlertSeverity{
				Critical: new(1),
				High:     new(1),
				Medium:   new(1),
				Low:      new(1),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "multiple pages aggregates counts",
			responses: []dependabotAlertsResponse{
				{
					Alerts: []*github.DependabotAlert{
						{SecurityAdvisory: &github.DependabotSecurityAdvisory{Severity: new("critical")}},
						{SecurityAdvisory: &github.DependabotSecurityAdvisory{Severity: new("high")}},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Alerts: []*github.DependabotAlert{
						{SecurityAdvisory: &github.DependabotSecurityAdvisory{Severity: new("critical")}},
						{SecurityAdvisory: &github.DependabotSecurityAdvisory{Severity: new("medium")}},
					},
					StatusCode: 200,
				},
			},
			wantCount: 4,
			wantSeverity: &DependabotAlertSeverity{
				Critical: new(2),
				High:     new(1),
				Medium:   new(1),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "alerts without severity advisory",
			responses: []dependabotAlertsResponse{
				{
					Alerts: []*github.DependabotAlert{
						{SecurityAdvisory: nil},
						{SecurityAdvisory: &github.DependabotSecurityAdvisory{Severity: new("high")}},
					},
					StatusCode: 200,
				},
			},
			wantCount: 2,
			wantSeverity: &DependabotAlertSeverity{
				High: new(1),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "permission denied",
			responses: []dependabotAlertsResponse{
				{StatusCode: 403, Error: "forbidden"},
			},
			wantCount:    0,
			wantSeverity: nil,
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
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/repos/test/test/dependabot/alerts?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Alerts)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryCountRepoDependabotAlerts(context.Background(), client, "test", "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}

			if !tt.wantOK {
				return
			}

			if result == nil {
				t.Fatal("result is nil")
			}

			if result.Open != tt.wantCount {
				t.Errorf("Open count = %d, want %d", result.Open, tt.wantCount)
			}

			// Check severity
			if tt.wantSeverity == nil {
				if result.Severity != nil {
					t.Errorf("Expected nil Severity, got %+v", result.Severity)
				}
			} else {
				if result.Severity == nil {
					t.Fatal("Expected non-nil Severity, got nil")
				}
				if !compareIntPtr(result.Severity.Critical, tt.wantSeverity.Critical) {
					t.Errorf("Critical = %v, want %v", result.Severity.Critical, tt.wantSeverity.Critical)
				}
				if !compareIntPtr(result.Severity.High, tt.wantSeverity.High) {
					t.Errorf("High = %v, want %v", result.Severity.High, tt.wantSeverity.High)
				}
				if !compareIntPtr(result.Severity.Medium, tt.wantSeverity.Medium) {
					t.Errorf("Medium = %v, want %v", result.Severity.Medium, tt.wantSeverity.Medium)
				}
				if !compareIntPtr(result.Severity.Low, tt.wantSeverity.Low) {
					t.Errorf("Low = %v, want %v", result.Severity.Low, tt.wantSeverity.Low)
				}
			}
		})
	}
}

// TestTryCountRepoCodeScanningAlerts tests CodeScanning alert counting with dual severity tracking.
func TestTryCountRepoCodeScanningAlerts(t *testing.T) {
	tests := []struct {
		name         string
		responses    []codeScanningAlertsResponse
		wantCount    int
		wantSeverity *CodeScanningAlertSeverity
		wantOK       bool
		wantWarnings int
	}{
		{
			name: "no alerts",
			responses: []codeScanningAlertsResponse{
				{Alerts: []*github.Alert{}, StatusCode: 200},
			},
			wantCount:    0,
			wantSeverity: nil,
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "security severity levels only",
			responses: []codeScanningAlertsResponse{
				{
					Alerts: []*github.Alert{
						{Rule: &github.Rule{SecuritySeverityLevel: new("critical")}},
						{Rule: &github.Rule{SecuritySeverityLevel: new("high")}},
					},
					StatusCode: 200,
				},
			},
			wantCount: 2,
			wantSeverity: &CodeScanningAlertSeverity{
				Critical: new(1),
				High:     new(1),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "rule severity levels only",
			responses: []codeScanningAlertsResponse{
				{
					Alerts: []*github.Alert{
						{Rule: &github.Rule{Severity: new("warning")}},
						{Rule: &github.Rule{Severity: new("note")}},
					},
					StatusCode: 200,
				},
			},
			wantCount: 2,
			wantSeverity: &CodeScanningAlertSeverity{
				Warning: new(1),
				Note:    new(1),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "both security and rule severity",
			responses: []codeScanningAlertsResponse{
				{
					Alerts: []*github.Alert{
						{Rule: &github.Rule{
							SecuritySeverityLevel: new("critical"),
							Severity:              new("warning"),
						}},
						{Rule: &github.Rule{
							SecuritySeverityLevel: new("high"),
							Severity:              new("error"),
						}},
					},
					StatusCode: 200,
				},
			},
			wantCount: 2,
			wantSeverity: &CodeScanningAlertSeverity{
				Critical: new(1),
				High:     new(1),
				Warning:  new(1),
				// Note: "error" is not tracked in rule severity
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "multiple pages aggregates counts",
			responses: []codeScanningAlertsResponse{
				{
					Alerts: []*github.Alert{
						{Rule: &github.Rule{SecuritySeverityLevel: new("critical")}},
					},
					StatusCode: 200,
					NextPage:   2,
				},
				{
					Alerts: []*github.Alert{
						{Rule: &github.Rule{SecuritySeverityLevel: new("critical")}},
						{Rule: &github.Rule{Severity: new("warning")}},
					},
					StatusCode: 200,
				},
			},
			wantCount: 3,
			wantSeverity: &CodeScanningAlertSeverity{
				Critical: new(2),
				Warning:  new(1),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "alerts without Rule field",
			responses: []codeScanningAlertsResponse{
				{
					Alerts: []*github.Alert{
						{Rule: nil}, // No rule
						{Rule: &github.Rule{SecuritySeverityLevel: new("high")}},
					},
					StatusCode: 200,
				},
			},
			wantCount: 2,
			wantSeverity: &CodeScanningAlertSeverity{
				High: new(1),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "alerts with nil severity fields",
			responses: []codeScanningAlertsResponse{
				{
					Alerts: []*github.Alert{
						{Rule: &github.Rule{SecuritySeverityLevel: nil, Severity: nil}},
						{Rule: &github.Rule{SecuritySeverityLevel: new("medium")}},
					},
					StatusCode: 200,
				},
			},
			wantCount: 2,
			wantSeverity: &CodeScanningAlertSeverity{
				Medium: new(1),
			},
			wantOK:       true,
			wantWarnings: 0,
		},
		{
			name: "permission denied",
			responses: []codeScanningAlertsResponse{
				{StatusCode: 403, Error: "forbidden"},
			},
			wantCount:    0,
			wantSeverity: nil,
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
					w.Header().Set("Link", fmt.Sprintf(`<http://api.github.com/repos/test/test/code-scanning/alerts?page=%d>; rel="next"`, resp.NextPage))
				}

				w.WriteHeader(resp.StatusCode)
				_ = json.NewEncoder(w).Encode(resp.Alerts)
			}))
			defer server.Close()

			client := github.NewClient(nil)
			client.BaseURL, _ = url.Parse(server.URL + "/")

			meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
			result, ok := tryCountRepoCodeScanningAlerts(context.Background(), client, "test", "test", meta)

			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if len(meta.Warnings) != tt.wantWarnings {
				t.Errorf("warnings count = %d, want %d", len(meta.Warnings), tt.wantWarnings)
			}

			if !tt.wantOK {
				return
			}

			if result == nil {
				t.Fatal("result is nil")
			}

			if result.Open != tt.wantCount {
				t.Errorf("Open count = %d, want %d", result.Open, tt.wantCount)
			}

			// Check severity
			if tt.wantSeverity == nil {
				if result.Severity != nil {
					t.Errorf("Expected nil Severity, got %+v", result.Severity)
				}
			} else {
				if result.Severity == nil {
					t.Fatal("Expected non-nil Severity, got nil")
				}
				if !compareIntPtr(result.Severity.Critical, tt.wantSeverity.Critical) {
					t.Errorf("Critical = %v, want %v", result.Severity.Critical, tt.wantSeverity.Critical)
				}
				if !compareIntPtr(result.Severity.High, tt.wantSeverity.High) {
					t.Errorf("High = %v, want %v", result.Severity.High, tt.wantSeverity.High)
				}
				if !compareIntPtr(result.Severity.Medium, tt.wantSeverity.Medium) {
					t.Errorf("Medium = %v, want %v", result.Severity.Medium, tt.wantSeverity.Medium)
				}
				if !compareIntPtr(result.Severity.Low, tt.wantSeverity.Low) {
					t.Errorf("Low = %v, want %v", result.Severity.Low, tt.wantSeverity.Low)
				}
				if !compareIntPtr(result.Severity.Warning, tt.wantSeverity.Warning) {
					t.Errorf("Warning = %v, want %v", result.Severity.Warning, tt.wantSeverity.Warning)
				}
				if !compareIntPtr(result.Severity.Note, tt.wantSeverity.Note) {
					t.Errorf("Note = %v, want %v", result.Severity.Note, tt.wantSeverity.Note)
				}
			}
		})
	}
}

// Helper types for mock responses
type dependabotAlertsResponse struct {
	Alerts     []*github.DependabotAlert
	StatusCode int
	NextPage   int
	Error      string
}

type codeScanningAlertsResponse struct {
	Alerts     []*github.Alert
	StatusCode int
	NextPage   int
	Error      string
}
