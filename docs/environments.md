# Environment variables

The release pipeline needs one secret. Everything else is derived from the
repository (or uses the built-in `GITHUB_TOKEN`).

| Variable | Where | Required by | Purpose |
| --- | --- | --- | --- |
| `CARGO_REGISTRY_TOKEN` | GitHub **environment secret** (`crates-io`) | `publish.yml` → crates.io publish | API token authorized to publish the `pscon` crate. Passed to `cargo publish` as an env var in that step only; never committed, never logged. |

## Setting `CARGO_REGISTRY_TOKEN`

1. On [crates.io](https://crates.io/me) → **Account Settings → API Tokens**,
   create a token authorized to publish `pscon` (scope it to that crate; do
   not grant broader rights than publishing).
2. In GitHub: **Settings → Environments → `crates-io` → Add environment
   secret**, name `CARGO_REGISTRY_TOKEN`, value = the token from step 1.
3. The publish job preflights the variable and fails fast with a setup
   message if it is missing, so a misconfigured secret never reaches
   `cargo publish`.

An environment secret (rather than a repository secret) keeps the token
scoped to the publish job's `crates-io` environment, where required-reviewer
protection can be added later without touching the workflows.

## Rotation

Regenerate the token on crates.io, update the environment secret, and delete
the old token. No workflow or code changes are needed. Trusted publishing
(OIDC) can replace this token later; see
[docs/publishing.md](publishing.md).
