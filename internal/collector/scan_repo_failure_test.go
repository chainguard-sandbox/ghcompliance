package collector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"

	ghclient "github.com/chainguard-sandbox/ghcompliance/pkg/github"
)

// TestScanOrg_FailedRepoStillInMap pins the I14 contract from
// docs/spec/collector.md §3.3: a repository that fails to collect must
// still appear in OrgScan.Repositories with ScanStatus=failed. Absence
// from the map should only mean absence from the org — never "we tried
// and gave up silently."
func TestScanOrg_FailedRepoStillInMap(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/rate_limit":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resources": map[string]any{
					"core": map[string]any{
						"limit":     5000,
						"remaining": 4500,
						"reset":     time.Now().Add(time.Hour).Unix(),
					},
				},
			})
		case r.URL.Path == "/orgs/test":
			_ = json.NewEncoder(w).Encode(&github.Organization{
				Login:                       github.Ptr("test"),
				DefaultRepoPermission:       github.Ptr("read"),
				TwoFactorRequirementEnabled: github.Ptr(true),
			})
		case r.URL.Path == "/orgs/test/repos":
			_ = json.NewEncoder(w).Encode([]*github.Repository{
				{Name: github.Ptr("good-repo"), Private: github.Ptr(false), DefaultBranch: github.Ptr("main")},
				{Name: github.Ptr("bad-repo"), Private: github.Ptr(true), DefaultBranch: github.Ptr("main")},
			})
		case r.URL.Path == "/repos/test/bad-repo":
			// Transient 500 on the bad repo's base call. With the I14
			// fix, this must still result in a map entry — the operator
			// needs to know we tried and failed, not that the repo
			// silently vanished.
			http.Error(w, `{"message":"Internal Server Error"}`, http.StatusInternalServerError)
		case r.URL.Path == "/repos/test/good-repo":
			_ = json.NewEncoder(w).Encode(&github.Repository{
				Name:          github.Ptr("good-repo"),
				Private:       github.Ptr(false),
				DefaultBranch: github.Ptr("main"),
				Permissions:   map[string]bool{"admin": true},
			})
		case strings.HasPrefix(r.URL.Path, "/repos/test/good-repo/"):
			// Make every sub-endpoint return an empty payload so the
			// good-repo path succeeds and ScanStatus=complete.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		default:
			// Other org-level endpoints return empty.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer server.Close()

	logger := clog.DefaultLogger()
	client := ghclient.NewClient("test-token", logger)
	client.BaseURL, _ = url.Parse(server.URL + "/")

	scan, err := ScanOrg(context.Background(), client, "test", logger, CollectorOptions{})
	if err != nil {
		t.Fatalf("ScanOrg returned unexpected error: %v", err)
	}
	if scan == nil {
		t.Fatal("expected non-nil OrgScan")
	}

	// I14 contract: both repos must be present in the map.
	if _, ok := scan.Repositories["good-repo"]; !ok {
		t.Error("good-repo missing from OrgScan.Repositories")
	}
	bad, ok := scan.Repositories["bad-repo"]
	if !ok {
		t.Fatal("bad-repo missing from OrgScan.Repositories — I14 regression: failed repos must surface, not vanish")
	}

	// The failed repo must be marked.
	if bad.CollectionMeta == nil {
		t.Fatal("bad-repo has nil CollectionMeta — operator cannot distinguish failure from success")
	}
	if bad.CollectionMeta.ScanStatus != ScanStatusFailed {
		t.Errorf("bad-repo ScanStatus = %q, want %q", bad.CollectionMeta.ScanStatus, ScanStatusFailed)
	}
	if len(bad.CollectionMeta.Warnings) == 0 {
		t.Error("bad-repo has no warnings — the failure cause must be captured")
	}
}
