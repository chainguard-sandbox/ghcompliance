package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoadPolicy_RejectsUnknownSeverity exercises the end-to-end path:
// a typoed severity in a policy YAML must cause LoadPolicy to fail with
// an error that names the offending rule and the bad value. This is the
// integration counterpart to TestParseSeverity_Rejected — same property,
// observed through the loader.
//
// Regression target for I4: a `serverity: ciritcal` typo previously
// loaded as `medium` and silently downgraded every finding for that
// rule.
func TestLoadPolicy_RejectsUnknownSeverity(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "typo.yaml")
	yaml := `apiVersion: ghcompliance/v1alpha1
kind: CompliancePolicy
metadata:
  name: typo-test
  organization: test-org
spec:
  repository:
    secret_scanning:
      required: true
      severity: ciritcal
`
	if err := os.WriteFile(policyPath, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	_, err := LoadPolicy(policyPath)
	if err == nil {
		t.Fatal("LoadPolicy with typoed severity returned nil error — silent default is the I4 bug")
	}

	// The error must name the rule and the bad value so the operator
	// can fix the policy without grep'ing.
	msg := err.Error()
	if !strings.Contains(msg, "secret_scanning") {
		t.Errorf("error does not name the offending rule: %q", msg)
	}
	if !strings.Contains(msg, "ciritcal") {
		t.Errorf("error does not echo the bad value: %q", msg)
	}
}

// TestLoadPolicy_RejectsEmptySeverity asserts that a rule with no severity
// field also fails to load. Severity is mandatory — a rule without
// severity has no operational meaning.
func TestLoadPolicy_RejectsEmptySeverity(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "empty.yaml")
	yaml := `apiVersion: ghcompliance/v1alpha1
kind: CompliancePolicy
metadata:
  name: empty-severity-test
  organization: test-org
spec:
  repository:
    secret_scanning:
      required: true
`
	if err := os.WriteFile(policyPath, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	_, err := LoadPolicy(policyPath)
	if err == nil {
		t.Fatal("LoadPolicy with missing severity returned nil error — silent default to medium is unsafe for a compliance tool")
	}
}

// TestLoadPolicy_AcceptsValidPolicy is the positive control: a
// well-formed policy with explicit severities must load cleanly. Without
// this, an over-eager validator could pass the rejection tests above by
// blocking everything.
func TestLoadPolicy_AcceptsValidPolicy(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "ok.yaml")
	yaml := `apiVersion: ghcompliance/v1alpha1
kind: CompliancePolicy
metadata:
  name: ok-test
  organization: test-org
spec:
  organization:
    two_factor_required:
      required: true
      severity: high
  repository:
    secret_scanning:
      required: true
      severity: critical
    push_protection:
      required: true
      severity: high
`
	if err := os.WriteFile(policyPath, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	pol, err := LoadPolicy(policyPath)
	if err != nil {
		t.Fatalf("LoadPolicy returned unexpected error: %v", err)
	}
	if pol.Spec.Organization == nil || pol.Spec.Organization.TwoFactorRequired == nil {
		t.Fatal("org policy did not survive round-trip")
	}
	if pol.Spec.Repository == nil || pol.Spec.Repository.SecretScanning == nil {
		t.Fatal("repo policy did not survive round-trip")
	}
}
