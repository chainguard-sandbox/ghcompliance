#!/usr/bin/env bash
# Convert a ghcompliance inventory JSON file to SQL INSERT statements.
# Usage: ./scripts/json-to-sql.sh path/to/inventory.json > output.sql
set -euo pipefail

INPUT="$1"

if [ ! -f "$INPUT" ]; then
    echo "ERROR: File not found: $INPUT" >&2
    exit 1
fi

# ghcompliance outputs JSONL (one JSON object per line).
# The scan data is the line with .msg == null. Extract it.
TMPFILE=$(mktemp)
jq -s '[.[] | select(.msg == null)][0]' "$INPUT" > "$TMPFILE"
trap 'rm -f "$TMPFILE"' EXIT

# Extract org name and scan timestamp
ORG=$(jq -r '.organization' "$TMPFILE")
SCANNED_AT=$(jq -r '.collected_at' "$TMPFILE")

echo "-- Generated from ghcompliance scan: $INPUT"
echo "-- Organization: $ORG"
echo "-- Scanned at: $SCANNED_AT"
echo ""

# Control types we track (ghcompliance JSON field -> sm:gh: suffix -> display name -> settings page)
# We emit per-repo security measures for each control

jq -r --arg org "$ORG" --arg ts "$SCANNED_AT" '
.repositories | to_entries[] |
.value as $repo |
.key as $name |

# Escape single quotes for SQL string literals: one single quote becomes
# two. Defense-in-depth — GitHub org/repo names cannot contain quotes
# today, so this just keeps the generated SQL well-formed regardless of
# input. The quote char is built via implode so this script (a single-
# quoted shell argument) embeds no literal quote.
([39] | implode) as $q |
($q + $q) as $qq |
($name | gsub($q; $qq)) as $name |
($org  | gsub($q; $qq)) as $org |
($ts   | gsub($q; $qq)) as $ts |

# Asset registration
"INSERT OR IGNORE INTO assets (id, asset_type_id, name, url)\nVALUES\n    (\u0027asset:repo:\($org)/\($name)\u0027, \u0027repository\u0027, \u0027\($name)\u0027,\n     \u0027https://github.com/\($org)/\($name)\u0027);\n",

# Secret Scanning
(if $repo.secret_scanning != null then
  (if $repo.secret_scanning then "implemented" else "planned" end) as $status |
  "INSERT OR IGNORE INTO security_measures\n    (id, name, description, asset_id, implementation_status, state, evidence_url, metadata)\nVALUES\n    (\u0027sm:gh:secret-scanning:\($org)/\($name)\u0027, \u0027Secret Scanning\u0027,\n     \u0027GitHub secret scanning detects exposed credentials in repository content\u0027,\n     \u0027asset:repo:\($org)/\($name)\u0027, \u0027\($status)\u0027, \u0027as_deployed\u0027,\n     \u0027https://github.com/\($org)/\($name)/settings/security_analysis\u0027,\n     \u0027{\"value\": \($repo.secret_scanning), \"scanned_at\": \"\($ts)\", \"source\": \"ghcompliance\", \"scope\": \"production\"}\u0027);\n"
else empty end),

# Push Protection
(if $repo.push_protection != null then
  (if $repo.push_protection then "implemented" else "planned" end) as $status |
  "INSERT OR IGNORE INTO security_measures\n    (id, name, description, asset_id, implementation_status, state, evidence_url, metadata)\nVALUES\n    (\u0027sm:gh:push-protection:\($org)/\($name)\u0027, \u0027Push Protection\u0027,\n     \u0027GitHub push protection blocks commits containing secrets before they are pushed\u0027,\n     \u0027asset:repo:\($org)/\($name)\u0027, \u0027\($status)\u0027, \u0027as_deployed\u0027,\n     \u0027https://github.com/\($org)/\($name)/settings/security_analysis\u0027,\n     \u0027{\"value\": \($repo.push_protection), \"scanned_at\": \"\($ts)\", \"source\": \"ghcompliance\", \"scope\": \"production\"}\u0027);\n"
else empty end),

# Dependabot Alerts
(if $repo.dependabot_alerts_enabled != null then
  (if $repo.dependabot_alerts_enabled then "implemented" else "planned" end) as $status |
  "INSERT OR IGNORE INTO security_measures\n    (id, name, description, asset_id, implementation_status, state, evidence_url, metadata)\nVALUES\n    (\u0027sm:gh:dependabot-alerts:\($org)/\($name)\u0027, \u0027Dependabot Alerts\u0027,\n     \u0027GitHub Dependabot alerts for known vulnerabilities in dependencies\u0027,\n     \u0027asset:repo:\($org)/\($name)\u0027, \u0027\($status)\u0027, \u0027as_deployed\u0027,\n     \u0027https://github.com/\($org)/\($name)/settings/security_analysis\u0027,\n     \u0027{\"value\": \($repo.dependabot_alerts_enabled), \"scanned_at\": \"\($ts)\", \"source\": \"ghcompliance\", \"scope\": \"production\"}\u0027);\n"
else empty end),

# Advanced Security (GHAS)
(if $repo.advanced_security != null then
  (if $repo.advanced_security then "implemented" else "planned" end) as $status |
  "INSERT OR IGNORE INTO security_measures\n    (id, name, description, asset_id, implementation_status, state, evidence_url, metadata)\nVALUES\n    (\u0027sm:gh:advanced-security:\($org)/\($name)\u0027, \u0027Advanced Security\u0027,\n     \u0027GitHub Advanced Security (GHAS) code scanning and analysis\u0027,\n     \u0027asset:repo:\($org)/\($name)\u0027, \u0027\($status)\u0027, \u0027as_deployed\u0027,\n     \u0027https://github.com/\($org)/\($name)/settings/security_analysis\u0027,\n     \u0027{\"value\": \($repo.advanced_security), \"scanned_at\": \"\($ts)\", \"source\": \"ghcompliance\", \"scope\": \"production\"}\u0027);\n"
else empty end),

# Private Vulnerability Reporting
(if $repo.private_vulnerability_reporting != null then
  (if $repo.private_vulnerability_reporting then "implemented" else "planned" end) as $status |
  "INSERT OR IGNORE INTO security_measures\n    (id, name, description, asset_id, implementation_status, state, evidence_url, metadata)\nVALUES\n    (\u0027sm:gh:private-vuln-reporting:\($org)/\($name)\u0027, \u0027Private Vulnerability Reporting\u0027,\n     \u0027GitHub private vulnerability reporting for coordinated disclosure\u0027,\n     \u0027asset:repo:\($org)/\($name)\u0027, \u0027\($status)\u0027, \u0027as_deployed\u0027,\n     \u0027https://github.com/\($org)/\($name)/settings/security_analysis\u0027,\n     \u0027{\"value\": \($repo.private_vulnerability_reporting), \"scanned_at\": \"\($ts)\", \"source\": \"ghcompliance\", \"scope\": \"production\"}\u0027);\n"
else empty end),

# Web Commit Signoff Required
(if $repo.web_commit_signoff_required != null then
  (if $repo.web_commit_signoff_required then "implemented" else "planned" end) as $status |
  "INSERT OR IGNORE INTO security_measures\n    (id, name, description, asset_id, implementation_status, state, evidence_url, metadata)\nVALUES\n    (\u0027sm:gh:commit-signoff:\($org)/\($name)\u0027, \u0027Commit Signoff Required\u0027,\n     \u0027Repository requires commit signoff for web-based commits\u0027,\n     \u0027asset:repo:\($org)/\($name)\u0027, \u0027\($status)\u0027, \u0027as_deployed\u0027,\n     \u0027https://github.com/\($org)/\($name)/settings\u0027,\n     \u0027{\"value\": \($repo.web_commit_signoff_required), \"scanned_at\": \"\($ts)\", \"source\": \"ghcompliance\", \"scope\": \"production\"}\u0027);\n"
else empty end),

# Has CODEOWNERS
(if $repo.has_codeowners != null then
  (if $repo.has_codeowners then "implemented" else "planned" end) as $status |
  "INSERT OR IGNORE INTO security_measures\n    (id, name, description, asset_id, implementation_status, state, evidence_url, metadata)\nVALUES\n    (\u0027sm:gh:codeowners:\($org)/\($name)\u0027, \u0027CODEOWNERS File\u0027,\n     \u0027Repository has a CODEOWNERS file defining code ownership\u0027,\n     \u0027asset:repo:\($org)/\($name)\u0027, \u0027\($status)\u0027, \u0027as_deployed\u0027,\n     \u0027https://github.com/\($org)/\($name)\u0027,\n     \u0027{\"value\": \($repo.has_codeowners), \"scanned_at\": \"\($ts)\", \"source\": \"ghcompliance\", \"scope\": \"production\"}\u0027);\n"
else empty end),

# Default Workflow Permissions
(if $repo.default_workflow_permissions != null then
  (if $repo.default_workflow_permissions == "read" then "implemented" else "planned" end) as $status |
  "INSERT OR IGNORE INTO security_measures\n    (id, name, description, asset_id, implementation_status, state, evidence_url, metadata)\nVALUES\n    (\u0027sm:gh:workflow-permissions:\($org)/\($name)\u0027, \u0027Workflow Permissions\u0027,\n     \u0027GitHub Actions default workflow permissions (read recommended)\u0027,\n     \u0027asset:repo:\($org)/\($name)\u0027, \u0027\($status)\u0027, \u0027as_deployed\u0027,\n     \u0027https://github.com/\($org)/\($name)/settings/actions\u0027,\n     \u0027{\"value\": \"\($repo.default_workflow_permissions)\", \"scanned_at\": \"\($ts)\", \"source\": \"ghcompliance\", \"scope\": \"production\"}\u0027);\n"
else empty end),

# Secret Scanning Validity Checks
(if $repo.secret_scanning_validity_checks != null then
  (if $repo.secret_scanning_validity_checks then "implemented" else "planned" end) as $status |
  "INSERT OR IGNORE INTO security_measures\n    (id, name, description, asset_id, implementation_status, state, evidence_url, metadata)\nVALUES\n    (\u0027sm:gh:secret-validity-checks:\($org)/\($name)\u0027, \u0027Secret Scanning Validity Checks\u0027,\n     \u0027GitHub validates detected secrets against provider APIs\u0027,\n     \u0027asset:repo:\($org)/\($name)\u0027, \u0027\($status)\u0027, \u0027as_deployed\u0027,\n     \u0027https://github.com/\($org)/\($name)/settings/security_analysis\u0027,\n     \u0027{\"value\": \($repo.secret_scanning_validity_checks), \"scanned_at\": \"\($ts)\", \"source\": \"ghcompliance\", \"scope\": \"production\"}\u0027);\n"
else empty end)

' "$TMPFILE" | while IFS= read -r line; do
    printf '%b\n' "$line"
done
