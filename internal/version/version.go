// Package version provides version information for ghcompliance.
package version

var (
	// Version is the semantic version (set via ldflags)
	Version = "dev"

	// GitCommit is the git commit hash (set via ldflags)
	GitCommit = "unknown"

	// BuildDate is the build timestamp (set via ldflags)
	BuildDate = "unknown"
)

// Info returns formatted version information.
func Info() string {
	return "ghcompliance " + Version + " (" + GitCommit + ") built on " + BuildDate
}
