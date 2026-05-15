// Property-based tests for the collector's pure helpers.
//
// The collector as a whole performs I/O and concurrent execution and is
// not amenable to property-based testing. The helpers in this file —
// handleAPIError and addWarning — are pure and carry the invariants in
// docs/spec/collector.md §2.3 and §2.4 that downstream consumers rely on.
//
// If you add a new warning code or change handleAPIError's response
// classification, you MUST either preserve every property here or amend
// docs/spec/collector.md first.

package collector

import (
	"errors"
	"net/http"
	"testing"

	"github.com/google/go-github/v80/github"
)

// TestProperty_HandleAPIError_Classification enforces spec §2.4: every
// combination of (err, response status) maps to a defined (return,
// warning) pair. This is the table from the spec, executed.
func TestProperty_HandleAPIError_Classification(t *testing.T) {
	t.Parallel()

	someErr := errors.New("upstream failure")

	tests := []struct {
		name        string
		err         error
		statusCode  int    // 0 means resp is nil
		wantSkip    bool   // expected return value
		wantWarning string // "" means no warning expected; else the code
	}{
		{
			name:        "no error: no skip, no warning",
			err:         nil,
			statusCode:  0,
			wantSkip:    false,
			wantWarning: "",
		},
		{
			name:        "no error with response: still no skip",
			err:         nil,
			statusCode:  200,
			wantSkip:    false,
			wantWarning: "",
		},
		{
			name:        "403 forbidden: skip with PERMISSION_DENIED",
			err:         someErr,
			statusCode:  http.StatusForbidden,
			wantSkip:    true,
			wantWarning: "PERMISSION_DENIED",
		},
		{
			name:        "404 not found: skip with PERMISSION_DENIED",
			err:         someErr,
			statusCode:  http.StatusNotFound,
			wantSkip:    true,
			wantWarning: "PERMISSION_DENIED",
		},
		{
			name:        "500 server error: skip with API_ERROR",
			err:         someErr,
			statusCode:  http.StatusInternalServerError,
			wantSkip:    true,
			wantWarning: "API_ERROR",
		},
		{
			name:        "429 rate limit: skip with API_ERROR (not classified as denied)",
			err:         someErr,
			statusCode:  http.StatusTooManyRequests,
			wantSkip:    true,
			wantWarning: "API_ERROR",
		},
		{
			name:        "401 unauthorized: skip with API_ERROR (per current behavior; 401 ≠ 403)",
			err:         someErr,
			statusCode:  http.StatusUnauthorized,
			wantSkip:    true,
			wantWarning: "API_ERROR",
		},
		{
			name:        "error with nil response: skip with API_ERROR",
			err:         someErr,
			statusCode:  0,
			wantSkip:    true,
			wantWarning: "API_ERROR",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var resp *github.Response
			if tc.statusCode != 0 {
				resp = &github.Response{Response: &http.Response{StatusCode: tc.statusCode}}
			}
			meta := &CollectionMetadata{}

			got := handleAPIError(resp, tc.err, "test_field", meta)

			if got != tc.wantSkip {
				t.Errorf("handleAPIError return: got %v, want %v", got, tc.wantSkip)
			}

			switch tc.wantWarning {
			case "":
				if len(meta.Warnings) != 0 {
					t.Errorf("expected no warning, got %d: %#v", len(meta.Warnings), meta.Warnings)
				}
			default:
				if len(meta.Warnings) != 1 {
					t.Fatalf("expected 1 warning, got %d", len(meta.Warnings))
				}
				if meta.Warnings[0].Code != tc.wantWarning {
					t.Errorf("warning code: got %q, want %q", meta.Warnings[0].Code, tc.wantWarning)
				}
				if meta.Warnings[0].Field != "test_field" {
					t.Errorf("warning field: got %q, want %q", meta.Warnings[0].Field, "test_field")
				}
			}
		})
	}
}

// TestProperty_HandleAPIError_WarningCodeClosed enforces spec §2.3: every
// warning code produced by handleAPIError is drawn from the closed set
// {PERMISSION_DENIED, FEATURE_UNAVAILABLE, API_ERROR}. We exhaustively
// sweep representative status codes and assert no other code escapes.
//
// FEATURE_UNAVAILABLE is reserved for future feature-detection paths and
// is not produced by handleAPIError today; the test treats its absence
// from handleAPIError as expected.
func TestProperty_HandleAPIError_WarningCodeClosed(t *testing.T) {
	t.Parallel()

	allowed := map[string]bool{
		"PERMISSION_DENIED":   true,
		"FEATURE_UNAVAILABLE": true,
		"API_ERROR":           true,
	}

	// Representative status codes spanning success, redirect, client error,
	// and server error families. Property: no code outside the allowed set.
	statusCodes := []int{0, 200, 201, 301, 400, 401, 403, 404, 409, 422, 429, 500, 502, 503, 504}

	for _, sc := range statusCodes {
		t.Run(http.StatusText(sc), func(t *testing.T) {
			t.Parallel()

			var resp *github.Response
			if sc != 0 {
				resp = &github.Response{Response: &http.Response{StatusCode: sc}}
			}
			meta := &CollectionMetadata{}
			_ = handleAPIError(resp, errors.New("forced error"), "x", meta)

			for _, w := range meta.Warnings {
				if !allowed[w.Code] {
					t.Errorf("status %d produced disallowed warning code %q (allowed: PERMISSION_DENIED, FEATURE_UNAVAILABLE, API_ERROR)", sc, w.Code)
				}
			}
		})
	}
}

// TestProperty_HandleAPIError_NoWarningOnSuccess enforces a corollary of
// §2.4: a nil error never produces a warning, regardless of response.
// This is the property the JSON output relies on — a "complete" scan
// must not have phantom warnings.
func TestProperty_HandleAPIError_NoWarningOnSuccess(t *testing.T) {
	t.Parallel()

	// Even pathological responses (nil, error status with no error returned)
	// must not produce a warning when err == nil.
	responses := []*github.Response{
		nil,
		{Response: &http.Response{StatusCode: 200}},
		{Response: &http.Response{StatusCode: 403}}, // status alone is not an error
		{Response: &http.Response{StatusCode: 500}},
	}

	for i, resp := range responses {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			meta := &CollectionMetadata{}
			got := handleAPIError(resp, nil, "x", meta)
			if got {
				t.Errorf("case %d: expected return false for nil error, got true", i)
			}
			if len(meta.Warnings) != 0 {
				t.Errorf("case %d: expected no warning for nil error, got %d", i, len(meta.Warnings))
			}
		})
	}
}

// TestProperty_AddWarning_Appends enforces that addWarning never
// overwrites existing warnings — every call appends. Order-preservation
// matters because operator-facing summaries display warnings in order.
func TestProperty_AddWarning_Appends(t *testing.T) {
	t.Parallel()

	meta := &CollectionMetadata{}
	addWarning(meta, "PERMISSION_DENIED", "field_a", "msg a")
	addWarning(meta, "API_ERROR", "field_b", "msg b")
	addWarning(meta, "PERMISSION_DENIED", "field_c", "msg c")

	if len(meta.Warnings) != 3 {
		t.Fatalf("expected 3 warnings, got %d", len(meta.Warnings))
	}
	want := []struct{ code, field string }{
		{"PERMISSION_DENIED", "field_a"},
		{"API_ERROR", "field_b"},
		{"PERMISSION_DENIED", "field_c"},
	}
	for i, w := range want {
		if meta.Warnings[i].Code != w.code || meta.Warnings[i].Field != w.field {
			t.Errorf("warning %d: got (%q, %q), want (%q, %q)",
				i, meta.Warnings[i].Code, meta.Warnings[i].Field, w.code, w.field)
		}
	}
}
