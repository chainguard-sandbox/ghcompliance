package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/google/go-github/v80/github"
	"github.com/spf13/cobra"

	"github.com/chainguard-sandbox/ghcompliance/internal/collector"
	"github.com/chainguard-sandbox/ghcompliance/internal/policy"
	"github.com/chainguard-sandbox/ghcompliance/internal/report"
	"github.com/chainguard-sandbox/ghcompliance/internal/version"
	"github.com/chainguard-sandbox/ghcompliance/pkg/compliance"
	ghclient "github.com/chainguard-sandbox/ghcompliance/pkg/github"
)

var rootCmd = &cobra.Command{
	Use:   "ghcompliance",
	Short: "GitHub compliance scanning and validation tool",
}

func main() {
	// Cobra prints the error; exit 2 marks a usage/tool error (see the exit
	// code contract documented on exitToolError).
	if err := rootCmd.Execute(); err != nil {
		os.Exit(2)
	}
}

var sensitiveFlag bool
var reposFile string

func init() {
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(inventoryCmd)
	rootCmd.AddCommand(versionCmd)
	// Enable `ghcompliance --version`; the `version` subcommand prints the
	// same detail. Both make version.Info()/BuildDate observable at runtime.
	rootCmd.Version = version.Version
	rootCmd.SetVersionTemplate(version.Info() + "\n")
	// --sensitive is a persistent flag so it applies to both subcommands.
	rootCmd.PersistentFlags().BoolVar(&sensitiveFlag, "sensitive", false,
		"collect identity-level PII: collaborator lists (with 2FA status), invitation emails, fine-grained PAT details")
	inventoryCmd.Flags().StringVar(&reposFile, "repos-file", "",
		"file of ORG/REPO targets, one per line; use - to read from stdin")
}

// Helper functions

func getToken() string {
	token := cmp.Or(os.Getenv("GH_TOKEN"), os.Getenv("GITHUB_TOKEN"))
	if token == "" {
		exitToolError("Error: GH_TOKEN or GITHUB_TOKEN environment variable not set\n")
	}
	return token
}

// exitToolError reports a tool failure to stderr and exits with code 2.
// Exit codes: 0 = success, 1 = scan completed with policy violations,
// 2 = the tool could not complete (bad input, missing token, API error).
func exitToolError(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format, args...)
	os.Exit(2)
}

func getLogger() *clog.Logger {
	return clog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
}

func getClient(token string, logger *clog.Logger) *ghclient.Client {
	httpClient := &github.Client{}
	ghClient := ghclient.NewClient(token, logger)
	ghClient.Client = httpClient.WithAuthToken(token)
	return ghClient
}

func parseOrgRepo(target string) (string, string, error) {
	parts := strings.SplitN(target, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("target must be in format ORG/REPO")
	}
	return parts[0], parts[1], nil
}

func isRepoTarget(target string) bool {
	return strings.Contains(target, "/")
}

// requireSingleOrg verifies every target is a valid ORG/REPO and that all
// targets share one organization, returning that org. Multi-org batches are
// rejected: repo mode collects org-level settings once for a single org and
// keys repositories by bare name, so mixing orgs would silently apply the
// wrong org settings and collide same-named repos across orgs. Run separate
// invocations per org instead.
func requireSingleOrg(targets []string) (string, error) {
	if len(targets) == 0 {
		return "", fmt.Errorf("no repository targets provided")
	}
	firstOrg, _, err := parseOrgRepo(targets[0])
	if err != nil {
		return "", err
	}
	for _, target := range targets[1:] {
		org, _, err := parseOrgRepo(target)
		if err != nil {
			return "", err
		}
		if org != firstOrg {
			return "", fmt.Errorf("all targets must belong to the same organization; got %q and %q (run a separate invocation per org)", firstOrg, org)
		}
	}
	return firstOrg, nil
}

// classifyScanArgs routes scan arguments by suffix: *.json is an inventory
// snapshot, *.yaml/*.yml is a policy file, and anything else is a scan target
// (ORG or ORG/REPO).
func classifyScanArgs(args []string) (inventoryFile, policyFile string, targets []string) {
	for _, arg := range args {
		switch {
		case strings.HasSuffix(arg, ".json"):
			inventoryFile = arg
		case strings.HasSuffix(arg, ".yaml") || strings.HasSuffix(arg, ".yml"):
			policyFile = arg
		default:
			targets = append(targets, arg)
		}
	}
	return inventoryFile, policyFile, targets
}

func outputJSON(data any) error {
	bytes, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	_, _ = os.Stdout.Write(bytes)      // Ignore stdout write errors in CLI
	_, _ = os.Stdout.WriteString("\n") // Ignore stdout write errors in CLI
	return nil
}

func loadInventory(path string) (*collector.OrgScan, error) {
	data, err := os.ReadFile(path) //nolint:gosec // User-provided path is intentional for CLI
	if err != nil {
		return nil, fmt.Errorf("reading inventory file: %w", err)
	}

	var scan collector.OrgScan
	if err := json.Unmarshal(data, &scan); err != nil {
		return nil, fmt.Errorf("parsing inventory JSON: %w", err)
	}

	return &scan, nil
}

// loadReposFile reads ORG/REPO targets from a file, one per line.
// Pass "-" to read from stdin. Blank lines and lines starting with "#" are ignored.
func loadReposFile(path string) ([]string, error) {
	var r io.Reader
	if path == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(path) //nolint:gosec // user-provided path is intentional for CLI
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		r = f
	}

	var repos []string
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		repos = append(repos, line)
	}
	return repos, scanner.Err()
}

// Commands

var scanCmd = &cobra.Command{
	Use:   "scan [inventory.json | ORG | ORG/REPO...] [policy-file]",
	Short: "Scan targets against policy (SARIF output)",
	Long: `Scan organization or repositories against a compliance policy.

If no policy file is provided, sensible security defaults are used.
Can scan from a previously generated inventory file (JSON) or live from GitHub.

Examples:
  # Scan entire organization with defaults
  ghcompliance scan myorg

  # Scan with custom policy
  ghcompliance scan myorg policy.yaml

  # Scan specific repositories
  ghcompliance scan myorg/repo1 myorg/repo2 policy.yaml

  # Scan from inventory file
  ghcompliance scan inventory.json policy.yaml`,
	Args: cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		ctx := context.Background()
		logger := getLogger()

		if sensitiveFlag {
			logger.WarnContext(ctx, "sensitive output enabled — output contains personal data (logins, emails, PAT details); handle and store accordingly",
				"fields", []string{"collaborator_logins", "invitation_emails", "pat_details"})
		}

		// Parse arguments: detect inventory file, policy file, and targets
		inventoryFile, policyFile, targets := classifyScanArgs(args)

		// Load policy
		var pol *policy.CompliancePolicy
		var err error
		if policyFile != "" {
			pol, err = policy.LoadPolicy(policyFile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error loading policy: %v\n", err)
				os.Exit(2)
			}
		} else {
			pol = policy.DefaultPolicy()
			logger.InfoContext(ctx, "using default policy")
		}

		var allResults []policy.EvaluationResult
		evaluator := policy.NewEvaluator(pol)
		// Track collection completeness so the SARIF report can flag a
		// partial/failed scan rather than presenting it as authoritative.
		scanStatus := collector.ScanStatusComplete

		if inventoryFile != "" {
			// Scan from inventory file
			logger.InfoContext(ctx, "scanning from inventory file", "file", inventoryFile)

			scan, err := loadInventory(inventoryFile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error loading inventory: %v\n", err)
				os.Exit(2)
			}
			scanStatus = collector.OrgScanStatus(scan)

			// Evaluate org controls
			if scan.OrgSettings != nil {
				orgResults := evaluator.EvaluateOrg(scan.OrgSettings)
				allResults = append(allResults, orgResults...)
			}

			// Evaluate each repo
			for _, repoControls := range scan.Repositories {
				repoResults := evaluator.EvaluateRepo(repoControls, pol.Spec.Repository)
				allResults = append(allResults, repoResults...)
			}
		} else if len(targets) == 0 {
			fmt.Fprintln(os.Stderr, "Error: at least one target (ORG, ORG/REPO, or inventory.json) is required")
			os.Exit(2)
		} else if len(targets) == 1 && !isRepoTarget(targets[0]) {
			// Org mode: scan entire organization live
			ghClient := getClient(getToken(), logger)
			org := targets[0]
			logger.InfoContext(ctx, "scanning organization", "org", org)

			scan, err := collector.ScanOrg(ctx, ghClient, org, logger, collector.CollectorOptions{Sensitive: sensitiveFlag})
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error scanning org: %v\n", err)
				os.Exit(2)
			}
			scanStatus = collector.OrgScanStatus(scan)

			// Evaluate org controls
			if scan.OrgSettings != nil {
				orgResults := evaluator.EvaluateOrg(scan.OrgSettings)
				allResults = append(allResults, orgResults...)
			}

			// Evaluate each repo
			for _, repoControls := range scan.Repositories {
				repoResults := evaluator.EvaluateRepo(repoControls, pol.Spec.Repository)
				allResults = append(allResults, repoResults...)
			}
		} else {
			// Repo mode: scan specific repositories live
			ghClient := getClient(getToken(), logger)

			// All targets must share one org: org settings are collected once.
			firstOrg, err := requireSingleOrg(targets)
			if err != nil {
				exitToolError("Error: %v\n", err)
			}

			// Pre-flight rate-limit check before any API calls (parity with inventory).
			if err := ghClient.CheckQuota(ctx, len(targets)); err != nil {
				exitToolError("Error: %v\n", err)
			}

			logger.InfoContext(ctx, "collecting org settings", "org", firstOrg)
			orgControls, err := collector.CollectOrg(ctx, ghClient.Client, firstOrg, logger, collector.CollectorOptions{Sensitive: sensitiveFlag})
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error collecting org controls: %v\n", err)
				os.Exit(2)
			}

			// Evaluate org controls
			orgResults := evaluator.EvaluateOrg(orgControls)
			allResults = append(allResults, orgResults...)

			statuses := []collector.ScanStatus{}
			if orgControls.CollectionMeta != nil {
				statuses = append(statuses, orgControls.CollectionMeta.ScanStatus)
			}

			// Collect and evaluate each repo
			for _, target := range targets {
				org, repo, err := parseOrgRepo(target)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error: %v\n", err)
					os.Exit(2)
				}

				logger.InfoContext(ctx, "scanning repository", "org", org, "repo", repo)

				controls, err := collector.CollectRepo(ctx, ghClient.Client, org, repo, logger, collector.CollectorOptions{Sensitive: sensitiveFlag})
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error collecting repo controls: %v\n", err)
					os.Exit(2)
				}
				if controls.CollectionMeta != nil {
					statuses = append(statuses, controls.CollectionMeta.ScanStatus)
				}

				results := evaluator.EvaluateRepo(controls, pol.Spec.Repository)
				allResults = append(allResults, results...)
			}
			scanStatus = collector.WorstStatus(statuses...)
		}

		sarifReport, err := report.GenerateSARIFWithStatus(allResults, pol, string(scanStatus))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error generating SARIF: %v\n", err)
			os.Exit(2)
		}

		if err := outputJSON(sarifReport); err != nil {
			fmt.Fprintf(os.Stderr, "Error marshaling SARIF: %v\n", err)
			os.Exit(2)
		}

		// Exit 1 if any policy violations were found so CI gates work:
		//   exit 0 = clean scan, no violations
		//   exit 1 = violations found (SARIF written to stdout)
		//   exit 2 = tool error (scan did not complete)
		for _, r := range allResults {
			if r.Outcome == compliance.OutcomeFail {
				os.Exit(1)
			}
		}
	},
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, _ []string) {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), version.Info())
	},
}

var inventoryCmd = &cobra.Command{
	Use:   "inventory [ORG | ORG/REPO...] [--repos-file FILE]",
	Short: "Capture point-in-time snapshot of settings (JSON output)",
	Long: `Capture an inventory snapshot of security settings for audit purposes.

The inventory records the actual state of GitHub settings at a specific
point in time, independent of any policy interpretation. Org settings are
always collected since repos can inherit org-level policies.

Examples:
  # Inventory entire org (org settings + all repos)
  ghcompliance inventory myorg

  # Inventory org settings + specific repos
  ghcompliance inventory myorg/repo1 myorg/repo2

  # Inventory repos listed in a file (one ORG/REPO per line)
  ghcompliance inventory --repos-file repos.txt > inventory.json

  # Same via stdin
  cat repos.txt | ghcompliance inventory --repos-file - > inventory.json`,
	Args: func(cmd *cobra.Command, args []string) error {
		if reposFile == "" && len(args) == 0 {
			return fmt.Errorf("requires at least one argument or --repos-file")
		}
		return nil
	},
	Run: func(cmd *cobra.Command, args []string) {
		ctx := context.Background()
		logger := getLogger()

		if sensitiveFlag {
			logger.WarnContext(ctx, "sensitive output enabled — output contains personal data (logins, emails, PAT details); handle and store accordingly",
				"fields", []string{"collaborator_logins", "invitation_emails", "pat_details"})
		}

		if reposFile != "" {
			loaded, err := loadReposFile(reposFile)
			if err != nil {
				exitToolError("Error reading --repos-file: %v\n", err)
			}
			if len(loaded) == 0 {
				exitToolError("Error: --repos-file contained no targets\n")
			}
			args = append(loaded, args...)
			for _, arg := range args {
				if !isRepoTarget(arg) {
					exitToolError("Error: %q is not in ORG/REPO format; --repos-file requires ORG/REPO targets\n", arg)
				}
			}
		}

		ghClient := getClient(getToken(), logger)

		if len(args) == 1 && !isRepoTarget(args[0]) {
			// Org mode: inventory entire organization (org + all repos)
			org := args[0]
			logger.InfoContext(ctx, "inventorying organization", "org", org)

			scan, err := collector.ScanOrg(ctx, ghClient, org, logger, collector.CollectorOptions{Sensitive: sensitiveFlag})
			if err != nil {
				exitToolError("Error inventorying org: %v\n", err)
			}

			if err := outputJSON(scan); err != nil {
				exitToolError("Error marshaling JSON: %v\n", err)
			}
		} else {
			// Repo mode - collect org settings once + specified repos.
			// All targets must share one org (org settings collected once;
			// repos keyed by bare name would otherwise collide across orgs).
			firstOrg, err := requireSingleOrg(args)
			if err != nil {
				exitToolError("Error: %v\n", err)
			}

			// Pre-flight rate-limit check before any API calls.
			if err := ghClient.CheckQuota(ctx, len(args)); err != nil {
				exitToolError("Error: %v\n", err)
			}

			// Build OrgScan structure for consistent output format
			scan := &collector.OrgScan{
				ScanStartedAt: time.Now().UTC().Truncate(time.Second),
				Version:       version.Version,
				GitCommit:     version.GitCommit,
				Organization:  firstOrg,
				Repositories:  make(map[string]*collector.RepoControls),
			}

			// Collect org settings once
			logger.InfoContext(ctx, "collecting org settings", "org", firstOrg)
			orgControls, err := collector.CollectOrg(ctx, ghClient.Client, firstOrg, logger, collector.CollectorOptions{Sensitive: sensitiveFlag})
			if err != nil {
				exitToolError("Error collecting org controls: %v\n", err)
			}
			scan.OrgSettings = orgControls

			// Collect specified repos
			for _, target := range args {
				org, repo, err := parseOrgRepo(target)
				if err != nil {
					exitToolError("Error: %v\n", err)
				}

				logger.InfoContext(ctx, "collecting repo controls", "org", org, "repo", repo)

				controls, err := collector.CollectRepo(ctx, ghClient.Client, org, repo, logger, collector.CollectorOptions{Sensitive: sensitiveFlag})
				if err != nil {
					exitToolError("Error collecting repo controls: %v\n", err)
				}

				scan.Repositories[repo] = controls
			}

			scan.ScanCompletedAt = time.Now().UTC().Truncate(time.Second)
			if err := outputJSON(scan); err != nil {
				exitToolError("Error marshaling JSON: %v\n", err)
			}
		}
	},
}
