# Evaluator specification

The policy evaluator (`internal/policy`) is a pure function from
`(Controls, Policy)` to a list of `EvaluationResult`. This document states
the properties that result-producing code is required to preserve, the
properties that consumers are entitled to assume, and the gaps where the
current implementation does not yet meet them.

The form is deliberately spare. The intent is that any change to the
evaluator can be reviewed against this document; any new evaluator
behavior must either satisfy these invariants or amend them here first.

## 1. Domain and codomain

1.1. The evaluator operates on two inputs:
- a `collector.OrgControls` or `collector.RepoControls` value (the *observation*);
- a `policy.CompliancePolicy` (the *specification*).

1.2. The evaluator produces a slice of `policy.EvaluationResult`. Each result
carries an `Outcome` of `OutcomePass`, `OutcomeFail`, or `OutcomeUnknown`.
The four values are mutually exclusive and exhaustive: `Pass`, `Fail`,
`Unknown`, `Skipped`. See §2.5 for their semantics.

1.3. The Outcome carries the operational meaning:

| Outcome | Observation | Specification |
| --- | --- | --- |
| `Pass`    | the control was observed | the observation satisfies the rule |
| `Fail`    | the control was observed | the observation violates the rule |
| `Unknown` | the control could not be observed | the rule's verdict is undefined |

1.4. The collector encodes "could not be observed" by leaving a `*bool` (or
analogous pointer) field set to `nil`. See
`internal/collector/types.go` for the invariant on pointer fields. The
evaluator MUST NOT distinguish between "the value was zero" and "the value
was missing" — only between "the pointer was non-nil" and "the pointer was
nil".

## 2. Universal invariants

The following must hold for every result produced by the evaluator.

2.1. **Severity preservation.** For any result `r` produced from a policy
rule `R`, `r.Severity == R.Severity`. The evaluator does not modify
severity for any reason — in particular, an `Unknown` outcome retains the
policy author's stated severity. An unobservable critical control is a
critical-severity Unknown, not an info-severity non-finding.

2.2. **Expected/Actual locality.** A result has `Expected != nil` and
`Actual != nil` if and only if `Outcome == Fail`. Pass and Unknown results
carry neither.

2.3. **Determinism.** `EvaluateOrg(c, p)` and `EvaluateRepo(c, rp)` are
pure functions. Two calls with values equal under `reflect.DeepEqual`
produce results equal under `reflect.DeepEqual`. No I/O, no time, no
random.

2.4. **No silent severity demotion.** An `Unknown` outcome is the only
mechanism by which an observation gap may affect a result. No code path
substitutes `SeverityInfo` (or any other value) for the policy's stated
severity when an observation is missing.

2.5. **Totality.** For every policy rule reachable in the policy —
both `OrgPolicy` fields evaluated by `EvaluateOrg` and `RepoPolicy`
fields (including `BranchProtection` and `Alerts.Dependabot`
sub-rules) evaluated by `EvaluateRepo` — the evaluator produces
exactly one `EvaluationResult`. There are no silent absences. The
result's `Outcome` distinguishes the four meaningful states:

| `Outcome` | When | SARIF kind | SARIF level |
| --- | --- | --- | --- |
| `Pass`    | the control was observed and satisfies the rule | (filtered) | n/a |
| `Fail`    | the control was observed and violates the rule  | (default — `fail`) | from rule severity |
| `Unknown` | the parent control object was not collected     | `review` | from rule severity |
| `Skipped` | the repository matched an exception pattern     | `notApplicable` | `none` (per SARIF 2.1.0 §3.27.9) |

A consumer can therefore compute, from the policy alone, the exact set
of `ControlID` values that must appear in the results — there is no
implicit "absence means N/A" semantics. Absence is forbidden.

Property tests in `internal/policy/property_test.go` enforce this for
both `EvaluateOrg` (`TestProperty_OrgTotality` — exercises all 12
declared org-policy fields) and `EvaluateRepo` (`TestProperty_Totality`,
`TestProperty_Totality_OutcomesByCase`). Adding a field to `OrgPolicy`
or `RepoPolicy` in `policy.go` without a matching evaluator branch
fails one of these tests by name.

2.6. **Schema denotes parsability, not admissibility.** The JSON
Schema at `schemas/policy-v1alpha1.json` is *generated* from the Go
struct definitions (`make schema`) and describes what `yaml.Unmarshal`
accepts in strict mode: structural shape, required fields, the closed
severity enum, the `apiVersion` const, and the kind enum. It does NOT
enforce the further admissibility constraints `LoadPolicy` applies at
runtime — regex compilation on exception patterns, and any cross-field
validation in `ValidatePolicy`. A YAML that passes the JSON Schema may
still be rejected by `LoadPolicy`. The reverse cannot happen: any YAML
accepted by `LoadPolicy` also passes the schema.

The two gauges are kept consistent by:
- The schema is generated from the source-of-truth Go structs; it
  cannot drift from them structurally.
- `make check-schema` fails CI if the committed schema is stale.
- `TestExamplePoliciesLoad` exercises every example YAML through
  `LoadPolicy`, catching anything the schema misses.

See also `internal/policy/policy.go` `LoadPolicy` docstring for the
strict-decoder rationale and `tools/gen-schema/main.go` for the
generator.

2.7. **Severity domain is closed at policy-load.** Every rule severity
field in a policy file must be one of `critical`, `high`, `medium`,
`low`, or `info` (case-insensitive; `informational` is accepted as an
alias for `info`). Unknown values — including typos like `ciritcal` and
empty strings — cause `LoadPolicy` to fail with an error naming the
rule and the offending value. The evaluator therefore never operates on
an out-of-domain severity. There is no silent default. A compliance
tool that interprets `serverity: critical` as `medium` is a generator
of false confidence; this invariant prohibits that class of bug at the
policy-load boundary.

## 3. Aspirational invariants

These properties should hold but are not yet enforced. They are
documented here so drift toward them is visible.

3.1. **Exception reason is carried in the result.** When a rule matches
an exception (Outcome=Skipped), the matched exception's `Reason` field
is not yet copied into the result. An auditor reviewing the JSON sees
that a rule was skipped but not *why*. The fix is straightforward: add
a `SkipReason` field to `EvaluationResult` and populate it when the
exception is matched. Not done in I3 because the evaluator does not
currently return the matched pattern from `MatchesException`.

## 4. Notes for consumers

4.1. `internal/report/sarif.go` filters out `OutcomePass` results.
It must not filter on the legacy `Passed` field (removed). It must
not assume `Outcome == Fail` for every non-pass result — `Unknown` and
`Skipped` results also surface, distinguished by `kind: "review"` and
`kind: "notApplicable"` respectively.

4.2. `cmd/ghcompliance-app/main.go` counts non-pass results (both Fail and
Unknown) when reporting violations. This is intentional: an Unknown is an
operator-triage event, not a clean pass.

4.3. Future consumers may rely on 2.1, 2.2, and 2.3. They must not rely
on 3.1, 3.2, or 3.3 until those are promoted out of section 3.

## 5. Amendment

Any change to the evaluator that affects an observable property listed
above SHOULD update this document in the same commit. A property test
(`internal/policy/property_test.go`) machine-checks the invariants in
section 2.
