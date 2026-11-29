# Separate Astro runtime and artifact sources

Implemented locally on 29 November 2026. Hosted adoption and exact-revision CI are
separate gates. This repair adds no route, account privilege, publishing attempt
or database migration. Schema 39 and the existing immutable JSON claim are retained.

## Why two exact identities

A corrected deployment executable may need to publish an already verified static
build. Rebuilding that same content must not be used to erase spent staging history.
The original build commit and the reviewed executable commit are two independently
pinned identities, not interchangeable proofs.

| Identity                     | Trusted setting or evidence                                        | Enforcement                                                                                       |
| ---------------------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------- |
| Artifact source              | Existing candidate configuration and retained stage/archive proofs | Candidate and uploader run/source/repository/workflow/hash/content checks stay unchanged          |
| Runtime source               | Optional server-only CMS_ASTRO_DEPLOY_HEAD_SHA                     | Exact current main and protected deployment run/first-attempt checks use this commit              |
| Public runtime policy        | head_sha plus optional artifact_head_sha                           | Protected policy digest and checkout/runtime context must match; caller JSON cannot select policy |
| Immutable deployment request | Optional runtime_head_sha                                          | Set by the trusted provider; claim, audit identity and canonical request hash retain it           |
| Signed workflow identity     | Server runtime policy and accepted SQL run                         | RSA issuer/key/subject/audience/code/run checks precede one-use authorization                     |
| Final success                | Original archives, exact operation and all public files            | Independent verification precedes the existing SQL completion transaction                         |

The optional request field is omitted for legacy same-source work. Historical
canonical bytes, hashes and v1 deployment-target fingerprints remain unchanged.
For split work, a v2 target fingerprint also binds the runtime SHA. The build SHA
and original archive evidence are never relabeled. Explicit same-source request
fields, malformed commits, omitted split policy and runtime/artifact substitutions
fail closed. Old parsers refuse the new field instead of treating it as authority.

See [the job-assigned bootstrap host repair](cms-oidc-bootstrap.md) for the separately
opt-in transport policy required after the fresh identity check. It does not change
the CMS signed-token issuer or approve a publishing attempt.

## OIDC response compatibility and diagnostics

The issuance parser requires one bounded compact value, permits optional integer
count metadata in 0..32768, and still rejects duplicate/unknown members, malformed
types, null count, oversized bodies/tokens and header injection. Count is neither
a token-length assertion nor authentication. Real identity verification remains
inside the CMS. Provider/receiver credentials stay separated and in memory.

The existing deployment-free identity workflow now reports three fixed booleans:
issuance_has_count, issuance_count_valid and issuance_has_unrecognized_fields.
It never emits a token, raw response, unknown field name/value, runner capability
or issuance URL/query. Its public metadata is not a verified CMS authorization.

The protected runtime adds closed phases for artifact acquisition, runtime client
construction, OIDC issuance, receiver authorization, write admission, Pages create,
report identity and operation report. Upstream errors/bodies are never interpolated.
The workflow waits 15 seconds before acquisition to allow the existing 10-second
dispatch POST plus 3-second acknowledgement cleanup window to settle. This is
scheduling only: missing/uncertain SQL acknowledgement still denies authorization.
There is no write retry and no timeout, lease or attempt-budget extension.

## Reviewed transition

1. Keep both writer flags off and the authored Pages workflow paused.
2. Close any old failed attempt only through its existing independently checked
   no-write recovery. Preserve its original run, outcome, claim and budget.
3. Commit/push the corrected source through the operator's workflow; require CI at
   that exact revision. Run the deployment-free identity/shape check before writing.
4. Preserve the original candidate/stage source setting and exact retained artifact
   IDs/hashes. Configure only the separately reviewed runtime commit, matching
   protected policy/artifact pin and exact UTF-8 policy digest.
5. Install the tested API through the reviewed private server handoff and verify
   readiness/authentication. A configuration/source change alone publishes nothing.
6. Reverify provider metadata and complete artifact bytes. Admit a separate permanent
   deployment UUID within the unchanged three-attempt lifetime limit.
7. Wait for terminal workflow/operation evidence, independently check every expected
   public file, then retain the real SQL completion. Do not infer success from dispatch.

Do not reset counters, insert a success/status manually, extend staging capacity,
delete artifacts to force recovery or pretend expired evidence is available.
If retained artifacts expire or another gate fails, stop with the real evidence.
Future content builds need their own reviewed current build source; do not leave
a previous artifact source configured and expect a new main-branch build to pass.

## Verification and limits

Full backend tests passed against disposable loopback PostgreSQL: 1669 tests and
subtests. Three additional SQL tests passed for split authorization/admission/
reporting, no-write retirement followed by a distinct runtime claim, and completion.
Public Go tests/vet passed; module statement coverage is 86.7%. This is module
coverage, not overall application coverage or proof of every possible attack.

Full homepage validation passed, including 25 unit tests and 27 repository tests.
The final full rerun includes the acknowledgement-delay guard. Joint real
compiled initial/update/empty fixtures passed: Go-generated split requests have
identical public-parser canonical bytes and the original archive evidence, with
EN/ID desktop/mobile/light/dark/accessibility and offline browsing checks.

The backend vulnerability scan found no reachable vulnerabilities, and one advisory
in a required module not called by this code. No dependency upgrade occurred.
Windows full tests skipped platform/link and explicit opt-in provider/Android/
recovery fixtures; compiled Astro fixtures were exercised separately by the joint
proof. The race detector and hosted repaired workflow are not claimed as run here.
No production outage/restore drill, new feature, migration or zero-risk guarantee.

Linux/amd64 API and administrative CLI cross-builds also passed with Go1.27.4,
without embedding credentials or uploading a binary. Final changed-source redacted
secret scans, installed Custy validation, formatting, whitespace and local-link/XML
checks passed for both development repositories. Both diagram pages were rendered
and visually reviewed. Exact committed-source CI and hosted adoption remain pending.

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
