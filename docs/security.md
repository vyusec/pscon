# Security and safety model

pscon is a reconnaissance tool. Use it only on systems you own or have explicit
permission to test.

## Scope enforcement

- `scope.txt` supports exact hosts, `*.example.com` wildcards, CIDR ranges, and
  `!` deny rules.
- Every HTTP request and every redirect hop is checked against scope.
- The default scope is the target host plus its subdomains.

Example:

```text
example.com
*.example.com
!internal.example.com
10.0.0.0/24
```

## Verification defaults

- Safe methods only: `GET`, `HEAD`, `OPTIONS`.
- `POST`, `PUT`, `PATCH`, and `DELETE` require `--unsafe-verify`.
- Verification is rate-limited per host and respects redirect scope.
- pscon does not send exploit payloads; it records status, headers, body hash,
  and a redacted snippet.

## Secrets & PII hunting

Every JavaScript/JSON/GraphQL asset — live or archived — is hunted for:

- **Credentials**: AWS, GitHub/GitLab, Slack, Stripe, Google, OpenAI,
  Anthropic, SendGrid, Twilio, npm, Heroku, Supabase, Discord/Telegram
  webhooks, JWTs, private keys, database URLs, bearer tokens.
- **PII**: emails, phone numbers, payment cards (Luhn-checked), US SSNs,
  IBANs (mod-97), private/internal IPs. Noise domains and invalid shapes
  are filtered; all values are stored masked only.

### Historical sources

Historical hunting is opt-in per provider and off by default. Each enabled
provider is queried for `.js` captures of the target host; fetched snapshots
are parsed and hunted with the same engines as live assets. Findings carry a
per-source `origin` label (`archive`, `arquivo`, or `commoncrawl`), the
capture timestamp, and the original URL. The original URL must still be in
scope; only the pinned provider hosts below are contacted outside the target
scope. Selection policy: candidates from **all** enabled sources are merged,
deduped by (cache-buster-stripped URL group, digest), and ranked by a single
quality score (`rank_candidates`: recency, JS-mime/extension certainty, path
quality, capture frequency, digest-group size; up to
`recon.historical_versions_per_url` distinct digests (default 2) per URL
group retained) before any fetch, so the shared cap is spent by
global rank rather than source order. Every fetched payload passes a content
gate (`classify_payload`): markup, pure-JSON, empty, or binary bodies
captured as `.js` are rejected before hunting, and the
`--archive-max` cap counts only snapshots actually hunted — rejected or
empty payloads never consume it. Historical hunting itself (and with it
the payload gate) is opt-in per source, and related-endpoint inference
is separately opt-in (`recon.infer_related_endpoints = false` by
default). When inference is enabled, candidates absent from every bundle
are probed only with safe methods — non-safe methods are converted to
GET — under the shared verification budget and the same scope checks as
observed endpoints; `versions.json` remains masked-only (endpoint paths,
priorities, and masked secret values — raw values never leave memory).
Set `recon.historical_ranking = "newest"`
(or `--archive-rank newest`) to restore the legacy per-source sequential
newest-first hunt; unknown values warn and fall back to `"scored"`.
Caps: `--archive-max <n>` (default 25) is a **single shared cap**
across all enabled historical sources, plus `--archive-from-year` /
`--archive-to-year` via config. A provider that is unreachable or returns an
error degrades gracefully: pscon logs a warning and continues with the
remaining sources. Providers receive only the pscon user-agent and target
host queries — no credentials, cookies, or scan data are sent to them.

- **Wayback / archive.org** (`--archive` or `recon.archive_enabled = true`):
  queries the Wayback CDX API on `web.archive.org` for `.js` captures and
  fetches them in scored rank order (see selection policy above; up to
  `recon.historical_versions_per_url` distinct digests (default 2) per URL
  group are retained, identical content is fetched once across sources). Only
  `web.archive.org` itself is contacted outside the target scope.
- **Arquivo.pt** (`--arquivo` or `recon.arquivo_enabled = true`): queries the
  Arquivo.pt text-search API and replays captures via the `id_` replay form
  on the pinned Arquivo.pt host, so the archived bytes are served without
  live-script rewriting.
- **Common Crawl** (`--commoncrawl` or `recon.commoncrawl_enabled = true`):
  queries the Common Crawl index for the target host, then fetches the
  matching WARC record(s) from the crawl data host with an HTTP range
  request and decompresses the record locally. Only the pinned index and
  data hosts are contacted.

### Smart verification

Findings are classified offline before any network call:

| Class | Meaning | Examples |
|---|---|---|
| `client_safe` | Browser-public by design | Firebase web config, Google Maps keys in Maps context, Supabase `anon` JWTs |
| `public_identifier` | Public unless restricted | Google API keys without Maps context |
| `live_credential` | Grants real access | Stripe live secret keys, GitHub tokens, AWS pairs, private keys |
| `likely_credential` | Probably real | Generic secret assignments, Discord/Telegram |
| `session_token` / `jwt` | Bearer/JWT shapes (decoded: `alg`, `exp`, `role`) | — |
| `pii` | Personal data | email/phone/card/SSN/IBAN/IP |
| `placeholder` | Example/test/docs values | demoted hard |

With `--verify-secrets`, `live_credential`/`likely_credential` findings
are validated against read-only provider identity endpoints (GitHub
`/user`, Stripe account, Slack `auth.test`, OpenAI models, SendGrid
scopes, Discord webhook GET). Confirmed-valid findings are boosted;
provider-rejected ones sink. Client-safe keys and PII are **never**
sent anywhere. Raw values are held in memory only for the check and
never stored; stored context is redacted.

```bash
pscon scan https://example.com --archive --verify-secrets --no-decisions
```

Smart verification applies identically to findings from live assets and from
every historical source (`archive`, `arquivo`, `commoncrawl`): classification
is origin-agnostic, and only `live_credential`/`likely_credential` findings
are ever sent to a provider identity endpoint.

- Secret values are masked in storage, reports, and cloud decision requests.
- Raw secret values are not stored by default.
- The cross-version history artifact (`versions.json`/`versions.md`, gated by
  `recon.emit_version_history`, on by default) contains endpoint paths,
  priorities, and **masked** secret values only — safe to share with AI
  providers; raw values never leave memory.
- Validation is opt-in and intended for safe, non-destructive provider checks.

## Local bridge

- Binds to `127.0.0.1` only.
- 256-bit random token, stored with mode `0600`.
- WebSocket origin allowlist.
- No wildcard CORS on the authenticated ingest endpoints.
- 64 MiB body cap.

## Extension permissions

The v3 extension requests:

- `scripting`, `activeTab`, `tabs`, `storage` for the existing scanner.
- `webRequest` for initial-load network capture.
- `alarms` for bridge reconnect keepalive.
- Host permissions for `<all_urls>` and localhost bridge endpoints.

The extension does not send data anywhere except the local pscon bridge. Cloud
decision calls are made by the CLI, not by the browser extension.

## Data handling

- Scan data is stored locally in `$PSCON_HOME/pscon.db`.
- Reports are written under `$PSCON_HOME/scans/<scan-id>/`.
- Cloud providers receive only the structured state needed for a decision.
- Use `pscon decisions preview` (planned) or inspect `docs/decisions.md` to see
  what is sent.
