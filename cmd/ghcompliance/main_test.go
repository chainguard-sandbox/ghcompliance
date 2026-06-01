package main

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/chainguard-sandbox/ghcompliance/internal/version"
)

func TestVersionCommand(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	versionCmd.SetOut(&buf)
	versionCmd.Run(versionCmd, nil)
	got := strings.TrimSpace(buf.String())
	if got != version.Info() {
		t.Errorf("version output = %q, want %q", got, version.Info())
	}
}

func TestParseOrgRepo(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in       string
		wantOrg  string
		wantRepo string
		wantErr  bool
	}{
		{"myorg/myrepo", "myorg", "myrepo", false},
		{"org/repo/extra", "org", "repo/extra", false}, // SplitN(2): repo keeps the rest
		{"myorg", "", "", true},
		{"/myrepo", "", "", true},
		{"myorg/", "", "", true},
		{"", "", "", true},
	}
	for _, tt := range tests {
		org, repo, err := parseOrgRepo(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("parseOrgRepo(%q) err = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if err == nil && (org != tt.wantOrg || repo != tt.wantRepo) {
			t.Errorf("parseOrgRepo(%q) = (%q,%q), want (%q,%q)", tt.in, org, repo, tt.wantOrg, tt.wantRepo)
		}
	}
}

func TestIsRepoTarget(t *testing.T) {
	t.Parallel()
	if !isRepoTarget("org/repo") {
		t.Error("isRepoTarget(org/repo) = false, want true")
	}
	if isRepoTarget("org") {
		t.Error("isRepoTarget(org) = true, want false")
	}
}

func TestRequireSingleOrg(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		targets []string
		wantOrg string
		wantErr bool
	}{
		{"single repo", []string{"org/a"}, "org", false},
		{"same org", []string{"org/a", "org/b", "org/c"}, "org", false},
		{"cross org rejected", []string{"orgA/a", "orgB/b"}, "", true},
		{"cross org later rejected", []string{"org/a", "org/b", "other/c"}, "", true},
		{"invalid target rejected", []string{"org/a", "notarepo"}, "", true},
		{"empty rejected", nil, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			org, err := requireSingleOrg(tt.targets)
			if (err != nil) != tt.wantErr {
				t.Fatalf("requireSingleOrg(%v) err = %v, wantErr %v", tt.targets, err, tt.wantErr)
			}
			if !tt.wantErr && org != tt.wantOrg {
				t.Errorf("requireSingleOrg(%v) = %q, want %q", tt.targets, org, tt.wantOrg)
			}
		})
	}
}

func TestClassifyScanArgs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		args          []string
		wantInventory string
		wantPolicy    string
		wantTargets   []string
	}{
		{"org only", []string{"myorg"}, "", "", []string{"myorg"}},
		{"org and policy", []string{"myorg", "policy.yaml"}, "", "policy.yaml", []string{"myorg"}},
		{"inventory and policy", []string{"inv.json", "p.yml"}, "inv.json", "p.yml", nil},
		{"repos and policy", []string{"o/r1", "o/r2", "policy.yaml"}, "", "policy.yaml", []string{"o/r1", "o/r2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			inv, pol, targets := classifyScanArgs(tt.args)
			if inv != tt.wantInventory || pol != tt.wantPolicy || !reflect.DeepEqual(targets, tt.wantTargets) {
				t.Errorf("classifyScanArgs(%v) = (%q,%q,%v), want (%q,%q,%v)",
					tt.args, inv, pol, targets, tt.wantInventory, tt.wantPolicy, tt.wantTargets)
			}
		})
	}
}
