package collector

import (
	"errors"
	"net/http"
	"testing"

	"github.com/google/go-github/v80/github"
)

func TestAddWarning(t *testing.T) {
	tests := []struct {
		name          string
		initialCount  int
		code          string
		field         string
		message       string
		wantCount     int
		wantLastCode  string
		wantLastField string
	}{
		{
			name:          "add first warning",
			initialCount:  0,
			code:          "PERMISSION_DENIED",
			field:         "repo_secret_scanning",
			message:       "HTTP 404: not found",
			wantCount:     1,
			wantLastCode:  "PERMISSION_DENIED",
			wantLastField: "repo_secret_scanning",
		},
		{
			name:          "add second warning",
			initialCount:  1,
			code:          "API_ERROR",
			field:         "org_webhooks",
			message:       "rate limit exceeded",
			wantCount:     2,
			wantLastCode:  "API_ERROR",
			wantLastField: "org_webhooks",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := &CollectionMetadata{
				Warnings: make([]CollectionWarning, tt.initialCount),
			}

			addWarning(meta, tt.code, tt.field, tt.message)

			if got := len(meta.Warnings); got != tt.wantCount {
				t.Errorf("addWarning() warning count = %d, want %d", got, tt.wantCount)
			}

			if tt.wantCount > 0 {
				last := meta.Warnings[len(meta.Warnings)-1]
				if last.Code != tt.wantLastCode {
					t.Errorf("addWarning() code = %q, want %q", last.Code, tt.wantLastCode)
				}
				if last.Field != tt.wantLastField {
					t.Errorf("addWarning() field = %q, want %q", last.Field, tt.wantLastField)
				}
				if last.Message != tt.message {
					t.Errorf("addWarning() message = %q, want %q", last.Message, tt.message)
				}
			}
		})
	}
}

func TestHandleAPIError(t *testing.T) {
	tests := []struct {
		name         string
		resp         *github.Response
		err          error
		field        string
		wantSkip     bool
		wantCode     string
		wantWarnings int
	}{
		{
			name:         "no error",
			resp:         &github.Response{Response: nil},
			err:          nil,
			field:        "test_field",
			wantSkip:     false,
			wantWarnings: 0,
		},
		{
			name: "403 forbidden",
			resp: &github.Response{
				Response: &http.Response{StatusCode: 403},
			},
			err:          errors.New("forbidden"),
			field:        "repo_secret_scanning",
			wantSkip:     true,
			wantCode:     "PERMISSION_DENIED",
			wantWarnings: 1,
		},
		{
			name: "404 not found",
			resp: &github.Response{
				Response: &http.Response{StatusCode: 404},
			},
			err:          errors.New("not found"),
			field:        "repo_branch_protection",
			wantSkip:     true,
			wantCode:     "PERMISSION_DENIED",
			wantWarnings: 1,
		},
		{
			name: "500 server error",
			resp: &github.Response{
				Response: &http.Response{StatusCode: 500},
			},
			err:          errors.New("internal server error"),
			field:        "org_settings",
			wantSkip:     true,
			wantCode:     "API_ERROR",
			wantWarnings: 1,
		},
		{
			name:         "error with nil response",
			resp:         nil,
			err:          errors.New("network timeout"),
			field:        "org_webhooks",
			wantSkip:     true,
			wantCode:     "API_ERROR",
			wantWarnings: 1,
		},
		{
			name: "422 unprocessable entity",
			resp: &github.Response{
				Response: &http.Response{StatusCode: 422},
			},
			err:          errors.New("validation failed"),
			field:        "repo_fork_settings",
			wantSkip:     true,
			wantCode:     "API_ERROR",
			wantWarnings: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := &CollectionMetadata{
				Warnings: []CollectionWarning{},
			}

			gotSkip := handleAPIError(tt.resp, tt.err, tt.field, meta)

			if gotSkip != tt.wantSkip {
				t.Errorf("handleAPIError() skip = %v, want %v", gotSkip, tt.wantSkip)
			}

			if got := len(meta.Warnings); got != tt.wantWarnings {
				t.Errorf("handleAPIError() warnings count = %d, want %d", got, tt.wantWarnings)
			}

			if tt.wantWarnings > 0 {
				warning := meta.Warnings[0]
				if warning.Code != tt.wantCode {
					t.Errorf("handleAPIError() warning code = %q, want %q", warning.Code, tt.wantCode)
				}
				if warning.Field != tt.field {
					t.Errorf("handleAPIError() warning field = %q, want %q", warning.Field, tt.field)
				}
				if warning.Message == "" {
					t.Error("handleAPIError() warning message is empty")
				}
			}
		})
	}
}

func TestHandleAPIError_MessageFormat(t *testing.T) {
	t.Run("permission denied message format", func(t *testing.T) {
		meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
		resp := &github.Response{
			Response: &http.Response{StatusCode: 404},
		}
		err := errors.New("not found")

		handleAPIError(resp, err, "test_field", meta)

		if len(meta.Warnings) != 1 {
			t.Fatalf("expected 1 warning, got %d", len(meta.Warnings))
		}

		msg := meta.Warnings[0].Message
		// Should contain HTTP status code
		if !contains(msg, "HTTP 404") {
			t.Errorf("message should contain 'HTTP 404', got: %q", msg)
		}
		// Should contain error message
		if !contains(msg, "not found") {
			t.Errorf("message should contain error text, got: %q", msg)
		}
	})

	t.Run("api error message format", func(t *testing.T) {
		meta := &CollectionMetadata{Warnings: []CollectionWarning{}}
		err := errors.New("rate limit exceeded")

		handleAPIError(nil, err, "test_field", meta)

		if len(meta.Warnings) != 1 {
			t.Fatalf("expected 1 warning, got %d", len(meta.Warnings))
		}

		msg := meta.Warnings[0].Message
		// Should contain error message
		if !contains(msg, "rate limit exceeded") {
			t.Errorf("message should contain error text, got: %q", msg)
		}
	})
}

// contains is a helper for string substring checks
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > len(substr) &&
		(s[:len(substr)] == substr || s[len(s)-len(substr):] == substr ||
			stringContains(s, substr)))
}

func stringContains(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
