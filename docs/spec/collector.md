# Collector specification

The collector (`internal/collector`) reads GitHub state via the API and
produces a snapshot — an `OrgScan` containing an `OrgControls` and a map
of `RepoControls`. The collector performs I/O and concurrent execution
(it does not retry — see §6); few of its properties are pure-functional.
This document
states what consumers may rely on and what they may not.

The collector is the source of truth for the *observation* half of the
evaluator's input. Its honesty is the precondition for the evaluator's
correctness.

## 1. Domain and codomain

1.1. **Inputs**: an authenticated GitHub client, an org name, a context.

1.2. **Output**: an `OrgScan` containing
- `OrgScan.OrgSettings` — exactly one `OrgControls` (non-nil on success);
- `OrgScan.Repositories` — a map keyed by repo name, each value a
  `RepoControls`.

1.3. **Field semantics**: each control struct distinguishes *observed* from
*unobservable* state through pointer fields.

## 2. Universal invariants

The following properties must hold on every collector run.

2.1. **Pointer nullity encodes observability.** For every `*bool`, `*int`,
`*string` field in `OrgControls` and `RepoControls`, `nil` means *the
control could not be observed* (permission denied, feature unavailable, or
upstream API error). A non-nil pointer is a fact about the live GitHub
configuration. Collector code MUST NOT silently substitute the zero value
for a missing observation.

2.2. **Concrete-bool fields are presumed observable.** Fields typed as
`bool` (not `*bool`) — e.g. `OrgControls.TwoFactorRequired`,
`RepoControls.Private` — are assumed always-returned by GitHub. If a
future endpoint change makes one unobservable, the field MUST be migrated
to `*bool` rather than silently recording `false`. This invariant is the
load-bearing assumption behind the evaluator's `OutcomeFail` versus
`OutcomeUnknown` distinction.

2.3. **Warning code is closed.** Every `CollectionWarning.Code` MUST be
one of:
- `PERMISSION_DENIED` (HTTP 403 or 404 on a sub-resource)
- `FEATURE_UNAVAILABLE` (endpoint exists but the org's plan or settings
  preclude data)
- `API_ERROR` (any other failure: 5xx, network, parse)

A consumer aggregating warnings may rely on this enumeration. Adding a new
code requires updating consumers — and this document.

2.4. **`handleAPIError` purity.** The helper at `internal/collector/org.go`
is a pure function from `(resp, err, field)` to `(should-skip, side-effect
on meta)`:

| `err` | `resp.StatusCode` | Returns | Warning written |
| --- | --- | --- | --- |
| nil | — | false | none |
| non-nil | 403 or 404 | true | `PERMISSION_DENIED` |
| non-nil | other or nil | true | `API_ERROR` |

The function does not retry, log, or call the network. Callers that
receive `true` MUST NOT continue to read fields from the failed response.

2.5. **`ScanStatus` reflects reality.** `CollectionMetadata.ScanStatus` is
set by `finalizeScanStatus` at every collector exit and is drawn from a
closed set of three values:

| Condition | `ScanStatus` |
| --- | --- |
| base API call returned data; no sub-collector recorded a warning | `"complete"` |
| base API call returned data; at least one sub-collector recorded a warning | `"partial"` |
| base API call did not return data; controls struct is effectively empty | `"failed"` |

The collector never writes `"complete"` unconditionally and never lies
about a partial scan. A consumer aggregating reports may rely on this
enumeration. Adding a new status requires updating this document and
every consumer that branches on the field.

The closed set is enforced at the type level: `ScanStatus` is a named
string type (`internal/collector/types.go`) with three exported
constants — `ScanStatusComplete`, `ScanStatusPartial`, `ScanStatusFailed`.
The compiler refuses literals outside the enumeration.

The base-call failure path also records a `PERMISSION_DENIED` warning
naming the entity (`"organization"` or `"repository"`), so a SARIF or
dashboard consumer can distinguish a server-rejected scan from an
otherwise-empty one.

2.6. **Failed-repo representability.** Every repository listed by
`Repositories.ListByOrg` MUST appear in `OrgScan.Repositories` after
the scan completes, regardless of whether `CollectRepo` succeeded.
When collection fails, the map entry carries `ScanStatus = "failed"`
and a warning describing the cause. Absence from the map therefore
means absence from the org — never "we tried and gave up silently."

`internal/collector/scan.go` synthesizes a stub `RepoControls` when
`CollectRepo` returns a nil pointer (the transient-error path
documented in §3.3). The stub records the error verbatim in a single
`API_ERROR` warning.

## 3. Aspirational invariants

These properties are claimed by the code's documentation or types but are
not enforced today. They are surfaced here so that drift is visible and
new code does not deepen the gap.

3.1. **Transient-error path preserves data (I15).** When the base API
call to `Organizations.Get` (`org.go:103`) or `Repositories.Get`
(`repo.go:53`) returns a non-403/404 error — e.g. 5xx, network timeout,
context cancel — the collector returns `(nil, err)`. The caller
(`scan.go:49`, `:63`, `:77`) propagates and aborts the entire `OrgScan`;
no JSON artifact is written. The §2.5 invariant therefore only protects
the *non-nil-controls* equivalence class: a transient 500 produces
neither a "failed" record nor a partial one.

Intended semantics: every error path returns a `*OrgControls` (or
`*RepoControls`) with `ScanStatus = "failed"` and a warning naming the
cause, so the operator's inventory file always tells the truth about
what was attempted. The error is still propagated for control flow, but
the data is not lost.

3.2. **Repository-key uniqueness (I16).** `OrgScan.Repositories` is a
map keyed by repo name. The aggregation in `scan.go` assumes
`Repositories.ListByOrg` produces distinct names across pagination
pages. If a duplicate ever appears, one worker silently overwrites the
other under the mutex. The fix is either: (a) detect duplicates and
record a warning, or (b) state the assumption as an invariant the
caller may rely on. Today it is neither.

3.3. **Warning messages do not leak upstream details (I17).** The
synthesized stub in `scan.go` for failed `CollectRepo` (§2.6) writes
the raw `err.Error()` into a `CollectionWarning.Message`. go-github's
error strings include the request URL — fine for `api.github.com`,
but a misconfigured `BaseURL` pointing at an internal GHES host, a
proxy-injected diagnostic, or a future round-tripper appending headers
would all flow into JSON shipped to GCS. The leak surface is narrow
today, uncapped tomorrow. Cap it: classify (HTTP status, category)
and write a fixed reason rather than the raw upstream string.

## 4. Notes for consumers

4.1. **Evaluator (`internal/policy`)** depends on §2.1 and §2.2. A
collector that silently substitutes zero values for missing observations
breaks the evaluator's `OutcomeUnknown` semantics in a way the evaluator
cannot detect.

4.2. **SARIF generator (`internal/report`)** surfaces scan completeness.
The `scan` command computes the worst `ScanStatus` across the org and all
repositories (`collector.WorstStatus` / `OrgScanStatus`, ordered
`failed > partial > complete`) and passes it to
`report.GenerateSARIFWithStatus`. A non-`complete` status sets the SARIF
invocation's `executionSuccessful` to `false` and records `scan_status`
as an invocation property, so downstream tools can flag "this report is
incomplete." A `complete` scan emits `executionSuccessful: true` with no
extra property. When §3.1 (CompletenessRatio) lands, the numeric ratio
becomes available to surface too.

4.3. **Operator-facing summaries (`cmd/ghcompliance*`)** must not treat
absence-from-`Repositories`-map as a signal until §3.4 is implemented.

## 5. Amendment

Changes that affect any property in §2 must update this document in the
same commit. Changes that resolve a gap in §3 should promote the
property to §2 and add a property test. Property tests for §2 live in
`internal/collector/property_test.go`.

## 5.1. Findings publication contract

Every scan produces SARIF that is **always** written to GCS at
`gs://<bucket>/<org>/reports/<ts>.sarif.json`. GCS is the canonical
store: the scan succeeds iff the GCS write succeeds.

The SARIF is **additionally** published to GitHub Code Scanning on a
best-effort basis:

- Per-repo findings → `<org>/<repo>` (via `Delivery.UploadSARIF`)
- Org-level findings → `<org>/.github` (via `Delivery.UploadOrgSARIF`)

Failure to publish to Code Scanning does NOT fail the scan. The
following are recognized non-fatal conditions, each producing an
informational log entry and continuing:

| Condition | Error sentinel | Caller behavior |
| --- | --- | --- |
| Org lacks GitHub Advanced Security (private repo, 403) | `ErrGHASRequired` | log "skipping Code Scanning upload (GHAS not enabled)"; continue |
| Org has no `.github` repository | `ErrAnchorRepoMissing` | log remediation hint ("create a .github repo to surface org findings"); continue |

This contract decouples the scan's audit-trail invariant (always
written to canonical store) from the dashboard publication concern
(best-effort, dependent on org's GitHub license). Operators without
GHAS still receive the full SARIF in GCS; operators with GHAS
additionally get the Security-tab dashboard for free.

**Operator knobs (all optional):**

| Env var | Default | Purpose |
| --- | --- | --- |
| `ORG_ANCHOR_BRANCH` | (default branch of `.github`) | Pin org findings to a named branch the operator controls. Push a remediation commit there to transition stale findings to "fixed" on next scan. |
| `FALLBACK_TO_ISSUES` | `false` | When GHAS upload fails, file (or update) a GitHub issue per repo with consolidated findings. Dedupe key: an open issue labeled `compliance` is reused via comment rather than replaced. |

**The `.github` anchor repo also receives the org-level findings.** To
avoid double-loading its Security tab (per-repo + org-scope under the
same ToolName), `.github` is exempt from the per-repo upload loop. Its
controls are still evaluated and stored in GCS; only the per-repo
publication is skipped.

**Per-installation GHAS detection is cached within a scan.** The first
`ErrGHASRequired` observed on a repo marks the entire installation as
GHAS-unavailable for the remainder of the scan, suppressing further
redundant 403 round-trips. Cache lives in-memory per `scanInstallation`
call; a fresh scan re-tests.

## 6. Resolved invariants log

- **I1** (resolved): `ScanStatus` reflects reality. See §2.5.
- **I4** (resolved): `ParseSeverity` refuses unknown values. See
  `docs/spec/evaluator.md` §2.5.
- **I6** (resolved by deletion): `DoWithRetry` and the surrounding retry
  surface had no callers and was removed. A retry function with zero
  call sites is not a feature; if retries become necessary, add them
  with at least one real caller.
- **I6 follow-up** (resolved by deletion): the panel review of I6
  caught more dead surface — `pkg/github/errors.go` exported a
  `ComplianceError` type with five constructors, only one of which had
  a caller (`NewPermissionError`, used by `Client.GetRateLimit`). Both
  the method and the file are gone; the package now uses plain
  `fmt.Errorf` wraps. The `Retryable` field on `ComplianceError` had
  no readers after the retry surface left.
- **I14** (resolved): failed repos now appear in
  `OrgScan.Repositories` with a stub `RepoControls` carrying
  `ScanStatus = "failed"`. See §2.6.
- **I2** (resolved by deletion): `FieldsCollected`, `FieldsAttempted`,
  `CompletenessRatio`, and `APICallsMade` were declared on
  `CollectionMetadata` but never written. They were removed from the
  struct rather than backfilled. Operators reading `inventory.json`
  rely on the `Warnings` array, which is computed; an always-zero
  metric is a lie in waiting. If a completeness signal becomes
  valuable, add it with the producer wired in at the same commit.
- **I3** (resolved): the evaluator is now total over its declared-rule
  domain. See `docs/spec/evaluator.md` §2.5.
- **I9** (resolved at the type level): the "atomic snapshot" claim was
  false — collection is concurrent and each entity records its own
  `CollectedAt`. Rather than refactor to true atomicity (which would
  require either freezing observations to a single transaction or
  running fully sequentially), `OrgScan.CollectedAt` was replaced with
  a pair: `ScanStartedAt` and `ScanCompletedAt`. The two timestamps
  bound the spread; per-entity timestamps lie inside the interval. The
  type now constrains the careless reader, not just the careful one:
  there is no longer a single "scan time" field to misinterpret.
