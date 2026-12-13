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

### Archive.org (Wayback) history

With `--archive` (or `recon.archive_enabled = true`), pscon queries the
Wayback CDX API for `.js` captures of the target host, fetches the newest
snapshot per unique file (digest-deduped), parses it, and hunts it with
the same engines. Findings carry `origin="archive"`, the Wayback
timestamp, and the original URL. The original URL must still be in scope;
only `web.archive.org` itself is contacted outside the target scope.
Caps: `--archive-max <n>` (default 25), `--archive-from-year` /
`--archive-to-year` via config.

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

- Secret values are masked in storage, reports, and cloud decision requests.
- Raw secret values are not stored by default.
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
