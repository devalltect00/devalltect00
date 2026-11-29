# Runtime source repair security evidence — 29 November 2026

Scope is the bounded OIDC response compatibility and separate exact runtime/build
identities described in [the implementation guide](../cms-runtime-sources.md). The original approved
content and provider/SQL history remain authoritative.

| Risk                            | Applied control                                                                                       | Evidence                                                                             |
| ------------------------------- | ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| Unreviewed executable           | Server-only runtime SHA, exact current main and runtime run/code checks, versioned target fingerprint | Configuration, provider preflight/observation and incarnation regressions            |
| Artifact relabeling             | Original stage SHA/proof/run IDs/digests remain pinned independently                                  | Request substitution tests and compiled initial/update/empty proof                   |
| Runtime downgrade or drift      | Optional SHA persisted in immutable request; repeated SQL reconstruction and signed runtime identity  | Real PostgreSQL prepare/consume/begin/report/completion and transition tests         |
| One-use bypass or history reset | Existing retirement/current pointer, finite claims, unchanged admission/report/completion services    | Old retirement then new claim preserves counts; original request immutability        |
| Provider-envelope mismatch      | Strict optional bounded integer count; required compact token and duplicate/unknown rejection         | 18 synthetic envelope cases, counted full exchange and existing negative tests       |
| Sensitive diagnostics           | Fixed phase codes and three boolean response-shape observations only                                  | Synthetic canaries prove token, unknown names/values and runner capability exclusion |
| Dispatch/ACK race               | Bounded scheduling delay before acquisition; accepted durable SQL state still mandatory               | Workflow guard plus existing missing/uncertain ACK SQL rejection tests               |
| False success                   | Exact operation/provenance/all expected public bytes before atomic SQL completion                     | Existing full suite, real SQL split completion and joint byte proof                  |

Full backend PostgreSQL suite:1669 tests/subtests passed. Additional split SQL cases:3
passed. Public Go tests/vet and full homepage validation passed. Public Go module
statement coverage:86.7%. Backend govulncheck reports zero reachable vulnerabilities
and one advisory in a required module the code does not call. No dependency changed.

A supplemental runner initially duplicated a test-only condition; vet rejected it.
The condition was corrected and the public Go suite/vet/coverage passed again.
The full suite's Windows/link and optional hosted/Android/recovery skips remain
explicit; no local race-detector, hosted repaired deployment, hosted restore or
penetration-test result is implied. Scoped redacted secret/format/whitespace checks
are recorded in the operational journal after execution, not inferred here.

No secret is embedded in requests/policy/docs. Runtime/source settings are not
credentials. No new endpoint, machine identity, privilege, budget extension,
migration, credential rotation or plan change. Hosted adoption remains gated by
the operator's exact source push/CI and guarded server configuration.

Final full homepage rerun passed25 unit/27 repository tests with zero Astro diagnostics.
Changed-source redacted secret scans, both Custy messages, formatting/whitespace and
link/XML checks passed. Linux/amd64 API/CLI builds passed; no binaries were uploaded.
No fresh history scan is implied: this action created no source commit. The native
diagram was visually corrected to keep arrows clear of text, then re-exported.

## Follow-up bootstrap transport repair

The fresh identity-only run observed numbered host3 while the prior protected
policy pinned host1. The [explicit regional policy](../cms-oidc-bootstrap.md)
keeps exact-origin legacy behavior and bounds the opt-in GitHub East US host family.
Tests cover destination/port/userinfo/query substitution and repeated runtime
source guards before credentials. TLS, no redirects/proxies, the independent CMS
signed-issuer/key/subject/audience/source/run policy and one-use SQL fences remain.
The mode broadens only the reviewed first-party bootstrap transport host set.
The 1..999 bound is a local restriction, not a vendor compatibility guarantee.
No hosted policy, admission, artifact, credential or database change is claimed.

## Closed command failure phases

The CLI entrypoint now preserves only these existing source-defined diagnostic
phases: ARTIFACT_ACQUISITION, RUNTIME_CLIENTS, OIDC_ISSUANCE,
RECEIVER_AUTHORIZATION, WRITE_ADMISSION, PAGES_CREATE, REPORT_IDENTITY and
OPERATION_REPORT. An unrecognized/wrapped/upstream string remains the constant
failure. Tests cover all phases, arbitrary errors and credential canaries. No
raw error, JWT, capability, URL query or response body is reflected. This changes
observability only; it grants no permission, retry or admission. Go tests/vet and
full homepage validation passed locally; exact new source CI/hosted adoption are
not claimed. The current live deployment remains on hold.
