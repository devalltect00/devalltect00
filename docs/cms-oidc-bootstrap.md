# GitHub job-assigned OIDC bootstrap hosts

This Astro-only compatibility repair is local. No protected policy has been
changed and no deployment admission has been consumed by this repair.

## Observed issue

The identity-only workflow [46256197464](https://github.com/devalltect00/devalltect00.github.io/actions/runs/46256197464)
succeeded at source `7a7147099db56fb91654fe37f55d67bc4ba0e8cf`.
Its safe metadata reported `run-actions-3-azure-eastus.actions.githubusercontent.com`.
The retained protected policy selects `run-actions-1-azure-eastus.actions.githubusercontent.com`.
A fixed host copied from a previous job therefore rejects this fresh job before
it reaches the CMS. The report is diagnostic metadata, not signature verification,
CMS permission or proof of the older failed workflow's private response. The
fresh response had no `count` field; its absence does not invalidate the separately
tested optional-count parser or establish an earlier failure's exact cause.

GitHub's [official toolkit](https://github.com/actions/toolkit/blob/main/packages/core/src/oidc-utils.ts)
uses the current job's `ACTIONS_ID_TOKEN_REQUEST_URL`.
[GitHub's OIDC guide](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-cloud-providers)
also documents this job-owned endpoint and separate bootstrap credential. Neither
source promises that one prior job's numbered host is permanent.

## Explicit protected policy

The existing `issuer_origin` field keeps exact-origin behavior for existing
policies. An operator can instead select the one literal mode
`github-actions-azure-eastus-v1` in the protected policy JSON, then review its exact
UTF-8 SHA256. Public dispatch/request JSON cannot select or change this mode.
Despite the legacy field name, this controls the bootstrap transport destination,
not the signed JWT's issuer or the private CMS trust policy.

The mode accepts only canonical HTTPS hosts matching
`run-actions-[1-9][0-9]{0,2}-azure-eastus.actions.githubusercontent.com`.
The 1..999 range is our conservative bounded restriction, not a GitHub guarantee.
Other regions/number formats/suffixes, explicit ports, user information, fragments,
root paths, duplicate query keys, a preselected audience and endpoints over4096
bytes fail closed. The accepted audience is appended from the protected policy.
No arbitrary wildcard, caller-provided pattern, redirect, proxy, insecure TLS,
credential logging or issuance retry is introduced. A future unrecognized host
still requires review; this is not a universal GitHub endpoint discovery service.

Exact source/workflow/repository/run/first-attempt/environment checks happen
before runner credentials are read. The mode selects only the current validated
job-owned endpoint. The existing transport then checks its exact resolved origin,
TLS and audience. Signed identity is still verified independently by the CMS,
including its fixed issuer, RSA key, subject, audience, exact runtime source,
accepted run and durable one-use authorization. Artifact source/pins and the
Pages admission, operation report and real SQL completion are unchanged.

## Tests and adoption

Synthetic tests cover both observed hosts, upper/lower numeric bounds, alternate
regions and hostile host suffixes, user information, ports, fragments, local IPs,
query substitution/duplication and size limits. Real constructor tests repeat
source/workflow/rerun/default-off guards before bootstrap credential access. The
file-based command test retains protected policy hash handling and the old
exact-origin negative control. These fixtures make no provider request.

Before adoption: pass local Go tests/vet and full `pnpm validate`, commit/push
through the operator's normal workflow and require CI on that exact source.
Then review the protected mode, distinct runtime/artifact pins and API upgrade
handoff. The original artifact source stays pinned. Both writer flags remain off
until fresh provider/SQL/complete-byte checks allow the remaining admission.
Do not infer a live deployment or successful SQL completion from these tests.

## Measured local result — 29 November 2026

Full `pnpm validate` passed: formatting, lint, zero Astro errors/warnings/hints,
25 unit tests, 27 repository tests and the production build. The standalone Go
suite passed 334 tests/subtests and vet passed. Coverage output: `ok  	devalltect/homepage/pages-tool	3.818s	coverage: 86.9% of statements`.
This is Go module statement coverage, not overall CMS coverage. The Windows local
run did not use the race detector; the pushed predecessor passed its Linux race
job. The new source still needs exact-commit CI before hosted adoption.

The committed predecessor Astro CI46255594789 and all six CMS CI46256191054 jobs
passed on their exact reviewed sources. Fresh read-only production checks retain
five successful deliveries, Astro pending, two retired deployment claims and one
unused admission. Both publishing flags remain false. Candidate15299052632 and
stage15299342352 are still available; their ordinary expiry is respectively
30 November2026 06:32:08Z and06:38:25Z. Expiry is not recovery permission.
No new dependency, provider write, SQL write, source commit, tag or migration was
performed during this local follow-up. The user controls the next Astro commit.
