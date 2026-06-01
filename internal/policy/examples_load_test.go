package policy

import (
	"path/filepath"
	"testing"
)

// TestExamplePoliciesLoad guards the shipped example policies: every YAML under
// examples/policies/ must load cleanly under strict unmarshalling. This catches
// schema drift between the code and the examples we point new users at.
func TestExamplePoliciesLoad(t *testing.T) {
	t.Parallel()

	matches, err := filepath.Glob("../../examples/policies/*.yaml")
	if err != nil {
		t.Fatalf("glob examples/policies: %v", err)
	}
	if len(matches) == 0 {
		t.Fatal("no example policies found under examples/policies/")
	}

	for _, path := range matches {
		t.Run(filepath.Base(path), func(t *testing.T) {
			t.Parallel()
			if _, err := LoadPolicy(path); err != nil {
				t.Errorf("LoadPolicy(%s) failed: %v", filepath.Base(path), err)
			}
		})
	}
}
