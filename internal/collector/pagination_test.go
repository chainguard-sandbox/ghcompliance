package collector

import (
	"testing"

	"github.com/google/go-github/v80/github"
)

func TestSetPaginationNextPage(t *testing.T) {
	tests := []struct {
		name     string
		opts     any
		nextPage int
		verify   func(any) int // function to extract the Page value
	}{
		{
			name:     "ListOptions direct",
			opts:     &github.ListOptions{},
			nextPage: 5,
			verify:   func(o any) int { return o.(*github.ListOptions).Page },
		},
		{
			name:     "ListAlertsOptions embedded",
			opts:     &github.ListAlertsOptions{},
			nextPage: 10,
			verify:   func(o any) int { return o.(*github.ListAlertsOptions).ListOptions.Page },
		},
		{
			name:     "SecretScanningAlertListOptions embedded",
			opts:     &github.SecretScanningAlertListOptions{},
			nextPage: 15,
			verify:   func(o any) int { return o.(*github.SecretScanningAlertListOptions).ListOptions.Page },
		},
		{
			name:     "AlertListOptions embedded",
			opts:     &github.AlertListOptions{},
			nextPage: 20,
			verify:   func(o any) int { return o.(*github.AlertListOptions).ListOptions.Page },
		},
		{
			name:     "ListCollaboratorsOptions direct",
			opts:     &github.ListCollaboratorsOptions{},
			nextPage: 25,
			verify:   func(o any) int { return o.(*github.ListCollaboratorsOptions).Page },
		},
		{
			name:     "ListOutsideCollaboratorsOptions direct",
			opts:     &github.ListOutsideCollaboratorsOptions{},
			nextPage: 30,
			verify:   func(o any) int { return o.(*github.ListOutsideCollaboratorsOptions).Page },
		},
		{
			name:     "RepositoryListRulesetsOptions direct",
			opts:     &github.RepositoryListRulesetsOptions{},
			nextPage: 35,
			verify:   func(o any) int { return o.(*github.RepositoryListRulesetsOptions).Page },
		},
		{
			name:     "EnvironmentListOptions direct",
			opts:     &github.EnvironmentListOptions{},
			nextPage: 40,
			verify:   func(o any) int { return o.(*github.EnvironmentListOptions).Page },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setPaginationNextPage(tt.opts, tt.nextPage)
			got := tt.verify(tt.opts)
			if got != tt.nextPage {
				t.Errorf("setPaginationNextPage() set Page = %d, want %d", got, tt.nextPage)
			}
		})
	}
}

func TestSetPaginationNextPage_Panic(t *testing.T) {
	// Test that unsupported types panic
	defer func() {
		if r := recover(); r == nil {
			t.Errorf("setPaginationNextPage() should panic on unsupported type")
		}
	}()

	// Use an unsupported type
	unsupported := struct{ Page int }{}
	setPaginationNextPage(&unsupported, 1)
}
