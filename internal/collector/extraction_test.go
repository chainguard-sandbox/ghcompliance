package collector

import (
	"testing"

	"github.com/google/go-github/v80/github"
)

func TestExtractSecuritySettings(t *testing.T) {
	tests := []struct {
		name     string
		repoData *github.Repository
		want     *RepoControls
	}{
		{
			name: "nil SecurityAndAnalysis returns early",
			repoData: &github.Repository{
				SecurityAndAnalysis: nil,
			},
			want: &RepoControls{
				SecretScanning:               nil,
				PushProtection:               nil,
				SecretScanningValidityChecks: nil,
				DependabotAlertsEnabled:      nil,
				AdvancedSecurity:             nil,
				WebCommitSignoffRequired:     nil, // Function returns early, doesn't set this field
			},
		},
		{
			name: "all security features enabled",
			repoData: &github.Repository{
				SecurityAndAnalysis: &github.SecurityAndAnalysis{
					SecretScanning: &github.SecretScanning{
						Status: github.Ptr(statusEnabled),
					},
					SecretScanningPushProtection: &github.SecretScanningPushProtection{
						Status: github.Ptr(statusEnabled),
					},
					SecretScanningValidityChecks: &github.SecretScanningValidityChecks{
						Status: github.Ptr(statusEnabled),
					},
					DependabotSecurityUpdates: &github.DependabotSecurityUpdates{
						Status: github.Ptr(statusEnabled),
					},
					AdvancedSecurity: &github.AdvancedSecurity{
						Status: github.Ptr(statusEnabled),
					},
				},
				WebCommitSignoffRequired: github.Ptr(true),
			},
			want: &RepoControls{
				SecretScanning:               github.Ptr(true),
				PushProtection:               github.Ptr(true),
				SecretScanningValidityChecks: github.Ptr(true),
				DependabotAlertsEnabled:      github.Ptr(true),
				AdvancedSecurity:             github.Ptr(true),
				WebCommitSignoffRequired:     github.Ptr(true),
			},
		},
		{
			name: "all security features disabled",
			repoData: &github.Repository{
				SecurityAndAnalysis: &github.SecurityAndAnalysis{
					SecretScanning: &github.SecretScanning{
						Status: github.Ptr("disabled"),
					},
					SecretScanningPushProtection: &github.SecretScanningPushProtection{
						Status: github.Ptr("disabled"),
					},
					SecretScanningValidityChecks: &github.SecretScanningValidityChecks{
						Status: github.Ptr("disabled"),
					},
					DependabotSecurityUpdates: &github.DependabotSecurityUpdates{
						Status: github.Ptr("disabled"),
					},
					AdvancedSecurity: &github.AdvancedSecurity{
						Status: github.Ptr("disabled"),
					},
				},
				WebCommitSignoffRequired: github.Ptr(false),
			},
			want: &RepoControls{
				SecretScanning:               github.Ptr(false),
				PushProtection:               github.Ptr(false),
				SecretScanningValidityChecks: github.Ptr(false),
				DependabotAlertsEnabled:      github.Ptr(false),
				AdvancedSecurity:             github.Ptr(false),
				WebCommitSignoffRequired:     github.Ptr(false),
			},
		},
		{
			name: "mixed security settings",
			repoData: &github.Repository{
				SecurityAndAnalysis: &github.SecurityAndAnalysis{
					SecretScanning: &github.SecretScanning{
						Status: github.Ptr(statusEnabled),
					},
					SecretScanningPushProtection: &github.SecretScanningPushProtection{
						Status: github.Ptr("disabled"),
					},
					SecretScanningValidityChecks: nil, // Not set
					DependabotSecurityUpdates: &github.DependabotSecurityUpdates{
						Status: github.Ptr(statusEnabled),
					},
					AdvancedSecurity: &github.AdvancedSecurity{
						Status: github.Ptr("disabled"),
					},
				},
				WebCommitSignoffRequired: github.Ptr(true),
			},
			want: &RepoControls{
				SecretScanning:               github.Ptr(true),
				PushProtection:               github.Ptr(false),
				SecretScanningValidityChecks: nil, // Should remain nil
				DependabotAlertsEnabled:      github.Ptr(true),
				AdvancedSecurity:             github.Ptr(false),
				WebCommitSignoffRequired:     github.Ptr(true),
			},
		},
		{
			name: "partial SecurityAndAnalysis fields",
			repoData: &github.Repository{
				SecurityAndAnalysis: &github.SecurityAndAnalysis{
					SecretScanning: &github.SecretScanning{
						Status: github.Ptr(statusEnabled),
					},
					// Other fields nil
				},
				WebCommitSignoffRequired: nil,
			},
			want: &RepoControls{
				SecretScanning:               github.Ptr(true),
				PushProtection:               nil,
				SecretScanningValidityChecks: nil,
				DependabotAlertsEnabled:      nil,
				AdvancedSecurity:             nil,
				WebCommitSignoffRequired:     github.Ptr(false), // GetWebCommitSignoffRequired returns false for nil repoData field
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			controls := &RepoControls{}
			extractSecuritySettings(controls, tt.repoData)

			// Compare each field
			if !compareBoolPtrTest(controls.SecretScanning, tt.want.SecretScanning) {
				t.Errorf("SecretScanning = %v, want %v", controls.SecretScanning, tt.want.SecretScanning)
			}
			if !compareBoolPtrTest(controls.PushProtection, tt.want.PushProtection) {
				t.Errorf("PushProtection = %v, want %v", controls.PushProtection, tt.want.PushProtection)
			}
			if !compareBoolPtrTest(controls.SecretScanningValidityChecks, tt.want.SecretScanningValidityChecks) {
				t.Errorf("SecretScanningValidityChecks = %v, want %v", controls.SecretScanningValidityChecks, tt.want.SecretScanningValidityChecks)
			}
			if !compareBoolPtrTest(controls.DependabotAlertsEnabled, tt.want.DependabotAlertsEnabled) {
				t.Errorf("DependabotAlertsEnabled = %v, want %v", controls.DependabotAlertsEnabled, tt.want.DependabotAlertsEnabled)
			}
			if !compareBoolPtrTest(controls.AdvancedSecurity, tt.want.AdvancedSecurity) {
				t.Errorf("AdvancedSecurity = %v, want %v", controls.AdvancedSecurity, tt.want.AdvancedSecurity)
			}
			if !compareBoolPtrTest(controls.WebCommitSignoffRequired, tt.want.WebCommitSignoffRequired) {
				t.Errorf("WebCommitSignoffRequired = %v, want %v", controls.WebCommitSignoffRequired, tt.want.WebCommitSignoffRequired)
			}
		})
	}
}

func TestExtractRepoConfig(t *testing.T) {
	tests := []struct {
		name     string
		repoData *github.Repository
		want     *RepoControls
	}{
		{
			name: "public non-archived repository",
			repoData: &github.Repository{
				Private:       github.Ptr(false),
				Visibility:    github.Ptr("public"),
				Archived:      github.Ptr(false),
				Disabled:      github.Ptr(false),
				Fork:          github.Ptr(false),
				IsTemplate:    github.Ptr(false),
				DefaultBranch: github.Ptr("main"),
			},
			want: &RepoControls{
				Private:       false,
				Visibility:    "public",
				Archived:      false,
				Disabled:      false,
				Fork:          false,
				Template:      false,
				DefaultBranch: "main",
			},
		},
		{
			name: "private archived fork",
			repoData: &github.Repository{
				Private:       github.Ptr(true),
				Visibility:    github.Ptr("private"),
				Archived:      github.Ptr(true),
				Disabled:      github.Ptr(false),
				Fork:          github.Ptr(true),
				IsTemplate:    github.Ptr(false),
				DefaultBranch: github.Ptr("master"),
			},
			want: &RepoControls{
				Private:       true,
				Visibility:    "private",
				Archived:      true,
				Disabled:      false,
				Fork:          true,
				Template:      false,
				DefaultBranch: "master",
			},
		},
		{
			name: "template repository",
			repoData: &github.Repository{
				Private:       github.Ptr(false),
				Visibility:    github.Ptr("public"),
				Archived:      github.Ptr(false),
				Disabled:      github.Ptr(false),
				Fork:          github.Ptr(false),
				IsTemplate:    github.Ptr(true),
				DefaultBranch: github.Ptr("main"),
			},
			want: &RepoControls{
				Private:       false,
				Visibility:    "public",
				Archived:      false,
				Disabled:      false,
				Fork:          false,
				Template:      true,
				DefaultBranch: "main",
			},
		},
		{
			name: "disabled repository",
			repoData: &github.Repository{
				Private:       github.Ptr(true),
				Visibility:    github.Ptr("private"),
				Archived:      github.Ptr(false),
				Disabled:      github.Ptr(true),
				Fork:          github.Ptr(false),
				IsTemplate:    github.Ptr(false),
				DefaultBranch: github.Ptr("develop"),
			},
			want: &RepoControls{
				Private:       true,
				Visibility:    "private",
				Archived:      false,
				Disabled:      true,
				Fork:          false,
				Template:      false,
				DefaultBranch: "develop",
			},
		},
		{
			name: "internal visibility",
			repoData: &github.Repository{
				Private:       github.Ptr(false),
				Visibility:    github.Ptr("internal"),
				Archived:      github.Ptr(false),
				Disabled:      github.Ptr(false),
				Fork:          github.Ptr(false),
				IsTemplate:    github.Ptr(false),
				DefaultBranch: github.Ptr("main"),
			},
			want: &RepoControls{
				Private:       false,
				Visibility:    "internal",
				Archived:      false,
				Disabled:      false,
				Fork:          false,
				Template:      false,
				DefaultBranch: "main",
			},
		},
		{
			name: "nil fields return zero values",
			repoData: &github.Repository{
				Private:       nil,
				Visibility:    nil,
				Archived:      nil,
				Disabled:      nil,
				Fork:          nil,
				IsTemplate:    nil,
				DefaultBranch: nil,
			},
			want: &RepoControls{
				Private:       false, // GetPrivate returns false for nil
				Visibility:    "",    // GetVisibility returns "" for nil
				Archived:      false,
				Disabled:      false,
				Fork:          false,
				Template:      false,
				DefaultBranch: "",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			controls := &RepoControls{}
			extractRepoConfig(controls, tt.repoData)

			if controls.Private != tt.want.Private {
				t.Errorf("Private = %v, want %v", controls.Private, tt.want.Private)
			}
			if controls.Visibility != tt.want.Visibility {
				t.Errorf("Visibility = %q, want %q", controls.Visibility, tt.want.Visibility)
			}
			if controls.Archived != tt.want.Archived {
				t.Errorf("Archived = %v, want %v", controls.Archived, tt.want.Archived)
			}
			if controls.Disabled != tt.want.Disabled {
				t.Errorf("Disabled = %v, want %v", controls.Disabled, tt.want.Disabled)
			}
			if controls.Fork != tt.want.Fork {
				t.Errorf("Fork = %v, want %v", controls.Fork, tt.want.Fork)
			}
			if controls.Template != tt.want.Template {
				t.Errorf("Template = %v, want %v", controls.Template, tt.want.Template)
			}
			if controls.DefaultBranch != tt.want.DefaultBranch {
				t.Errorf("DefaultBranch = %q, want %q", controls.DefaultBranch, tt.want.DefaultBranch)
			}
		})
	}
}

// Helper function for comparing bool pointers
func compareBoolPtrTest(a, b *bool) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
