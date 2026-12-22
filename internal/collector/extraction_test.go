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
						Status: new(statusEnabled),
					},
					SecretScanningPushProtection: &github.SecretScanningPushProtection{
						Status: new(statusEnabled),
					},
					SecretScanningValidityChecks: &github.SecretScanningValidityChecks{
						Status: new(statusEnabled),
					},
					DependabotSecurityUpdates: &github.DependabotSecurityUpdates{
						Status: new(statusEnabled),
					},
					AdvancedSecurity: &github.AdvancedSecurity{
						Status: new(statusEnabled),
					},
				},
				WebCommitSignoffRequired: new(true),
			},
			want: &RepoControls{
				SecretScanning:               new(true),
				PushProtection:               new(true),
				SecretScanningValidityChecks: new(true),
				DependabotAlertsEnabled:      new(true),
				AdvancedSecurity:             new(true),
				WebCommitSignoffRequired:     new(true),
			},
		},
		{
			name: "all security features disabled",
			repoData: &github.Repository{
				SecurityAndAnalysis: &github.SecurityAndAnalysis{
					SecretScanning: &github.SecretScanning{
						Status: new("disabled"),
					},
					SecretScanningPushProtection: &github.SecretScanningPushProtection{
						Status: new("disabled"),
					},
					SecretScanningValidityChecks: &github.SecretScanningValidityChecks{
						Status: new("disabled"),
					},
					DependabotSecurityUpdates: &github.DependabotSecurityUpdates{
						Status: new("disabled"),
					},
					AdvancedSecurity: &github.AdvancedSecurity{
						Status: new("disabled"),
					},
				},
				WebCommitSignoffRequired: new(false),
			},
			want: &RepoControls{
				SecretScanning:               new(false),
				PushProtection:               new(false),
				SecretScanningValidityChecks: new(false),
				DependabotAlertsEnabled:      new(false),
				AdvancedSecurity:             new(false),
				WebCommitSignoffRequired:     new(false),
			},
		},
		{
			name: "mixed security settings",
			repoData: &github.Repository{
				SecurityAndAnalysis: &github.SecurityAndAnalysis{
					SecretScanning: &github.SecretScanning{
						Status: new(statusEnabled),
					},
					SecretScanningPushProtection: &github.SecretScanningPushProtection{
						Status: new("disabled"),
					},
					SecretScanningValidityChecks: nil, // Not set
					DependabotSecurityUpdates: &github.DependabotSecurityUpdates{
						Status: new(statusEnabled),
					},
					AdvancedSecurity: &github.AdvancedSecurity{
						Status: new("disabled"),
					},
				},
				WebCommitSignoffRequired: new(true),
			},
			want: &RepoControls{
				SecretScanning:               new(true),
				PushProtection:               new(false),
				SecretScanningValidityChecks: nil, // Should remain nil
				DependabotAlertsEnabled:      new(true),
				AdvancedSecurity:             new(false),
				WebCommitSignoffRequired:     new(true),
			},
		},
		{
			name: "partial SecurityAndAnalysis fields",
			repoData: &github.Repository{
				SecurityAndAnalysis: &github.SecurityAndAnalysis{
					SecretScanning: &github.SecretScanning{
						Status: new(statusEnabled),
					},
					// Other fields nil
				},
				WebCommitSignoffRequired: nil,
			},
			want: &RepoControls{
				SecretScanning:               new(true),
				PushProtection:               nil,
				SecretScanningValidityChecks: nil,
				DependabotAlertsEnabled:      nil,
				AdvancedSecurity:             nil,
				WebCommitSignoffRequired:     new(false), // GetWebCommitSignoffRequired returns false for nil repoData field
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
				Private:       new(false),
				Visibility:    new("public"),
				Archived:      new(false),
				Disabled:      new(false),
				Fork:          new(false),
				IsTemplate:    new(false),
				DefaultBranch: new("main"),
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
				Private:       new(true),
				Visibility:    new("private"),
				Archived:      new(true),
				Disabled:      new(false),
				Fork:          new(true),
				IsTemplate:    new(false),
				DefaultBranch: new("master"),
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
				Private:       new(false),
				Visibility:    new("public"),
				Archived:      new(false),
				Disabled:      new(false),
				Fork:          new(false),
				IsTemplate:    new(true),
				DefaultBranch: new("main"),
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
				Private:       new(true),
				Visibility:    new("private"),
				Archived:      new(false),
				Disabled:      new(true),
				Fork:          new(false),
				IsTemplate:    new(false),
				DefaultBranch: new("develop"),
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
				Private:       new(false),
				Visibility:    new("internal"),
				Archived:      new(false),
				Disabled:      new(false),
				Fork:          new(false),
				IsTemplate:    new(false),
				DefaultBranch: new("main"),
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
