package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"
)

// TestFinalizeScanStatus pins the contract from docs/spec/collector.md §2.5:
// status reflects what actually happened, never lies "complete" by default.
//
// Regression target for I1: every scan reported "complete" regardless of
// how many sub-collectors failed.
func TestFinalizeScanStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		warnings    []CollectionWarning
		hardFailure bool
		want        ScanStatus
	}{
		{
			name:        "no warnings, no hard failure: complete",
			warnings:    nil,
			hardFailure: false,
			want:        ScanStatusComplete,
		},
		{
			name:        "empty warnings slice, no hard failure: complete",
			warnings:    []CollectionWarning{},
			hardFailure: false,
			want:        ScanStatusComplete,
		},
		{
			name:        "one warning: partial",
			warnings:    []CollectionWarning{{Code: "PERMISSION_DENIED", Field: "x"}},
			hardFailure: false,
			want:        ScanStatusPartial,
		},
		{
			name: "multiple warnings: partial",
			warnings: []CollectionWarning{
				{Code: "PERMISSION_DENIED", Field: "x"},
				{Code: "API_ERROR", Field: "y"},
			},
			hardFailure: false,
			want:        ScanStatusPartial,
		},
		{
			name:        "hard failure with no warnings: failed",
			warnings:    nil,
			hardFailure: true,
			want:        ScanStatusFailed,
		},
		{
			name:        "hard failure overrides warnings: failed wins over partial",
			warnings:    []CollectionWarning{{Code: "PERMISSION_DENIED", Field: "x"}},
			hardFailure: true,
			want:        ScanStatusFailed,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			meta := &CollectionMetadata{Warnings: tc.warnings}
			finalizeScanStatus(meta, tc.hardFailure)
			if meta.ScanStatus != tc.want {
				t.Errorf("ScanStatus = %q, want %q", meta.ScanStatus, tc.want)
			}
		})
	}
}

// TestCollectOrg_BaseAPIFailure_ScanStatusFailed exercises the end-to-end
// path for I1's hard-failure branch: when the base Organizations.Get
// returns 403, the resulting OrgControls.CollectionMeta.ScanStatus MUST
// be "failed" — not "complete" — and a PERMISSION_DENIED warning MUST be
// recorded naming the organization endpoint.
func TestCollectOrg_BaseAPIFailure_ScanStatusFailed(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/orgs/test" {
			http.Error(w, `{"message":"Not Found"}`, http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := github.NewClient(nil)
	client.BaseURL, _ = url.Parse(server.URL + "/")

	controls, err := CollectOrg(context.Background(), client, "test", clog.DefaultLogger(), CollectorOptions{})
	if err != nil {
		t.Fatalf("CollectOrg returned unexpected error: %v", err)
	}
	if controls == nil {
		t.Fatal("expected non-nil controls even on failed base call")
	}
	if controls.CollectionMeta.ScanStatus != ScanStatusFailed {
		t.Errorf("ScanStatus = %q, want %q — base API failure must surface as failed, not the default complete",
			controls.CollectionMeta.ScanStatus, ScanStatusFailed)
	}
	if len(controls.CollectionMeta.Warnings) == 0 {
		t.Error("expected a warning recording the failed base call; got none")
	} else {
		w := controls.CollectionMeta.Warnings[0]
		if w.Code != "PERMISSION_DENIED" {
			t.Errorf("warning code = %q, want PERMISSION_DENIED", w.Code)
		}
		if w.Field != "organization" {
			t.Errorf("warning field = %q, want %q", w.Field, "organization")
		}
	}
}

// TestCollectRepo_BaseAPIFailure_ScanStatusFailed is the repo counterpart
// to the org test above. Asserts the same contract: a 403 on the base
// Repositories.Get must produce ScanStatus="failed" with a recorded
// warning, not a silent "complete" containing zero values.
func TestCollectRepo_BaseAPIFailure_ScanStatusFailed(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/test/test" {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := github.NewClient(nil)
	client.BaseURL, _ = url.Parse(server.URL + "/")

	controls, err := CollectRepo(context.Background(), client, "test", "test", clog.DefaultLogger(), CollectorOptions{})
	if err != nil {
		t.Fatalf("CollectRepo returned unexpected error: %v", err)
	}
	if controls == nil {
		t.Fatal("expected non-nil controls even on failed base call")
	}
	if controls.CollectionMeta.ScanStatus != ScanStatusFailed {
		t.Errorf("ScanStatus = %q, want %q", controls.CollectionMeta.ScanStatus, ScanStatusFailed)
	}
	if len(controls.CollectionMeta.Warnings) == 0 {
		t.Error("expected a warning recording the failed base call; got none")
	} else {
		w := controls.CollectionMeta.Warnings[0]
		if w.Code != "PERMISSION_DENIED" {
			t.Errorf("warning code = %q, want PERMISSION_DENIED", w.Code)
		}
		if w.Field != "repository" {
			t.Errorf("warning field = %q, want %q", w.Field, "repository")
		}
	}
}
