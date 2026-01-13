package collector

import (
	"fmt"

	"github.com/google/go-github/v80/github"
)

// setPaginationNextPage sets the next page for offset-based pagination on any GitHub options struct.
//
// This helper handles the ambiguous selector problem where some options structs embed both
// ListOptions and ListCursorOptions, both of which define a Page field with different types
// (int vs string). Without this helper, code like `opts.Page = resp.NextPage` would fail
// to compile with "ambiguous selector opts.Page" errors.
//
// The function panics on unhandled types to ensure new option types are explicitly supported,
// providing fail-fast behavior during development and testing.
//
// Supported types:
//   - *github.ListOptions - Direct usage
//   - *github.ListAlertsOptions - Embeds both ListOptions and ListCursorOptions
//   - *github.AlertListOptions - Embeds both ListOptions and ListCursorOptions
//   - *github.SecretScanningAlertListOptions - Embeds both ListOptions and ListCursorOptions
//   - *github.ListCollaboratorsOptions - Embeds ListOptions
//   - *github.ListOutsideCollaboratorsOptions - Embeds ListOptions
//   - *github.RepositoryListRulesetsOptions - Embeds ListOptions
//   - *github.EnvironmentListOptions - Embeds ListOptions
//
// Add new types as case statements when introducing new collectors that use different option types.
func setPaginationNextPage(opts any, nextPage int) {
	switch v := opts.(type) {
	case *github.ListOptions:
		v.Page = nextPage
	case *github.ListAlertsOptions:
		v.ListOptions.Page = nextPage
	case *github.AlertListOptions:
		v.ListOptions.Page = nextPage
	case *github.SecretScanningAlertListOptions:
		v.ListOptions.Page = nextPage
	case *github.ListCollaboratorsOptions:
		v.Page = nextPage
	case *github.ListOutsideCollaboratorsOptions:
		v.Page = nextPage
	case *github.RepositoryListRulesetsOptions:
		v.Page = nextPage
	case *github.EnvironmentListOptions:
		v.Page = nextPage
	default:
		panic(fmt.Sprintf("setPaginationNextPage: unhandled type %T - add this type to the switch statement", opts))
	}
}
