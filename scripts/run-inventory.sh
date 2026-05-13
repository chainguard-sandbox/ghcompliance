#!/bin/bash
# Run ghcompliance inventory in batches against a list of repos.
#
# Required env var:
#   INVENTORY_REPOS    Newline-separated list of repos in `org/repo` form,
#                      OR path to a file containing one repo per line.
#
# Optional env var:
#   BATCH_SIZE         Repos per batch (default: 150)
#   MIN_RATE_LIMIT     Pause if remaining < this value (default: 1500)
#
# Usage:
#   bash scripts/run-inventory.sh          # all batches
#   bash scripts/run-inventory.sh 1        # batch 1 only

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
GHC_DIR="$(dirname "$SCRIPT_DIR")"
DATA_DIR="$GHC_DIR/data"
BATCH_SIZE="${BATCH_SIZE:-150}"
MIN_RATE_LIMIT="${MIN_RATE_LIMIT:-1500}"
BATCH_FILTER="${1:-all}"

if [ -z "${INVENTORY_REPOS:-}" ]; then
    echo "ERROR: INVENTORY_REPOS not set."
    echo "  Set to newline-separated repos in 'org/repo' form, or to a file path."
    echo "Examples:"
    echo "  INVENTORY_REPOS=\$(cat repos.txt) bash scripts/run-inventory.sh"
    echo "  INVENTORY_REPOS=repos.txt bash scripts/run-inventory.sh"
    exit 1
fi

if [ ! -f "$GHC_DIR/bin/ghcompliance" ]; then
    echo "ERROR: ghcompliance binary not found at $GHC_DIR/bin/ghcompliance"
    echo "Run 'make build' first."
    exit 1
fi

mkdir -p "$DATA_DIR"

# Load repos. If INVENTORY_REPOS is a file path, read it; otherwise treat
# it as the literal newline-separated list.
REPOS=()
if [ -f "$INVENTORY_REPOS" ]; then
    while IFS= read -r line; do
        [ -n "$line" ] && REPOS+=("$line")
    done < "$INVENTORY_REPOS"
else
    while IFS= read -r line; do
        [ -n "$line" ] && REPOS+=("$line")
    done <<< "$INVENTORY_REPOS"
fi

TOTAL=${#REPOS[@]}
echo "Loaded $TOTAL repos from INVENTORY_REPOS"

if [ "$TOTAL" -eq 0 ]; then
    echo "ERROR: INVENTORY_REPOS yielded zero repos"
    exit 1
fi

# Split into batches
BATCH_COUNT=$(( (TOTAL + BATCH_SIZE - 1) / BATCH_SIZE ))
echo "Will run $BATCH_COUNT batch(es) of up to $BATCH_SIZE repos"
echo ""

check_rate_limit() {
    local remaining
    remaining=$(gh api rate_limit --jq '.rate.remaining')
    echo "GitHub API rate limit remaining: $remaining"
    if [ "$remaining" -lt "$MIN_RATE_LIMIT" ]; then
        local reset
        reset=$(gh api rate_limit --jq '.rate.reset')
        local now
        now=$(date +%s)
        local wait_secs=$(( reset - now + 10 ))
        if [ "$wait_secs" -gt 0 ]; then
            echo "Rate limit too low (<$MIN_RATE_LIMIT). Sleeping ${wait_secs}s until reset..."
            sleep "$wait_secs"
        fi
    fi
}

run_batch() {
    local batch_num=$1
    local start=$(( (batch_num - 1) * BATCH_SIZE ))
    local end=$(( start + BATCH_SIZE ))
    if [ "$end" -gt "$TOTAL" ]; then
        end=$TOTAL
    fi
    local count=$(( end - start ))

    echo "=== Batch $batch_num: repos $((start+1))-$end ($count repos) ==="

    check_rate_limit

    local batch_repos=("${REPOS[@]:$start:$count}")
    local outfile="$DATA_DIR/batch-${batch_num}.json"

    echo "Running ghcompliance inventory -> $outfile"
    GH_TOKEN=$(gh auth token) "$GHC_DIR/bin/ghcompliance" inventory "${batch_repos[@]}" > "$outfile"

    echo "Batch $batch_num complete: $(wc -c < "$outfile" | tr -d ' ') bytes"
    echo ""
}

if [ "$BATCH_FILTER" = "all" ]; then
    for (( b=1; b<=BATCH_COUNT; b++ )); do
        run_batch "$b"
    done
    echo "All batches complete. JSON saved to $DATA_DIR/"
else
    if [ "$BATCH_FILTER" -lt 1 ] || [ "$BATCH_FILTER" -gt "$BATCH_COUNT" ]; then
        echo "ERROR: Invalid batch number $BATCH_FILTER (valid: 1-$BATCH_COUNT)"
        exit 1
    fi
    run_batch "$BATCH_FILTER"
fi
