# Historical-JS sources research: Arquivo.pt + Common Crawl

Spec for adding two historical-JS sources alongside the existing Wayback
support (`src/engine/archive.rs`, `ArchiveClient::discover_js` /
`fetch_snapshot`, `hunt_archive` in `src/engine/scan.rs`). Read this as the
implementable contract: endpoint shapes, example payloads, discovery
strategy, fetch mechanics, failure mapping, rate limits, and scope rules.

- Probed **2026-12-13** (UTC) from the pscon dev host with `curl`
  (`-A "Mozilla/5.0 (research) pscon-probe"`). Every URL below marked
  *probed* was actually requested; request/response excerpts are trimmed
  but faithful. Docs consulted are cited in §9.
- Existing Wayback invariants to reuse, not reinvent (§0): a dedicated
  client that bypasses target scope only for the *archive host*, manual
  redirect following with per-hop revalidation, scope-check of the
  *original* URL before any fetch, scored cross-source ranking via
  `rank_candidates` (up to `recon.historical_versions_per_url` distinct
  digests per URL group, default 2; identical (group, digest) fetched
  once), a post-fetch payload gate rejecting
  non-JS bodies before hunting, size-capped bodies refused (never hunted
  truncated), failures logged
  and non-fatal to the scan.

> Terminology: **CDX row** = one index record (one capture of one URL).
> **Snapshot** = a selected (original URL, capture) pair to fetch+hunt,
> mirroring `ArchivedSnapshot`. Field names differ per source (`status`
> vs `statuscode`, `url` vs `original`) — normalize at parse time.

---

## 0. What exists today (Wayback), and what carries over

| Piece (`archive.rs` / `scan.rs`) | Behaviour to mirror for new sources |
|---|---|
| `ArchiveClient::is_archive_url` + `get_final` | Dedicated reqwest client, `redirect::Policy::none()`, manual hops (max 5), every hop must stay HTTPS on the one archive host; refuse otherwise. |
| `discover_js` | Prefix query `url={www-stripped-host}/*`, two shapes (server mime-filter + unfiltered with client-side `.js` filter), two-year windows newest-first, no server `collapse`, early-stop when distinct canonical JS URLs ≥ `max(4 × discovery pool, 500)`. |
| `select_snapshots` | Drop non-200, non-JS, bad timestamp, non-canonicalizable, out-of-host-tree; then delegate to shared `rank_candidates` (keep ≤ `recon.historical_versions_per_url` (default 2) distinct digests per cache-buster-stripped URL group, within-source (group,digest) dedupe, score sort, cap; cross-source (group,digest) dedupe happens later in the scan-level global merge in `scan.rs`). Legacy per-source newest-only order is available via `recon.historical_ranking = "newest"`. |
| `canonicalize_original` | Parse with `url` crate; http/https only; strip fragment + userinfo; lowercase host. Reuse verbatim. |
| `fetch_snapshot` | Refuse truncated bodies; retry once on 429/5xx/interstitial/empty; never hunt partial. |
| `hunt_archive` (`scan.rs`) | Scope filter *before* the semaphore batch; success-counted cap (`archive_max_snapshots`) with a wider discovery pool (`archive_discovery_size`, default 2×); per-snapshot timeout; findings tagged `origin="archive"`, `source="wayback:{ts}"`. |

Differences that force new code per source: Arquivo replay is a plain
GET (no WARC parsing); Common Crawl has **no replay endpoint** — fetch
is a ranged S3 GET + gunzip + WARC/HTTP unwrap (§3.2). Common Crawl
discovery is per-collection (monthly crawls), so "year windows" become
"collection walk" (§2.2).

Suggested module shape (for the implementer; not built by this doc):
`src/engine/archive_arquivo.rs` + `src/engine/archive_cc.rs`, or one
`archive_sources.rs` with a `HistoricalSource` trait
(`discover_js(...) -> Vec<ArchivedSnapshot-like>`, `fetch(...) -> String`)
reusing `canonicalize_original`, `host_belongs`, `normalize_timestamp`,
`read_capped`, and the `hunt_archive` pool/cap loop. Tag findings
`source="arquivo:{ts}"` / `source="commoncrawl:{collection}:{ts}"` so
provenance stays distinguishable from `wayback:{ts}`.

---

## 1. Per-source endpoints, params, response shapes

### 1.1 Arquivo.pt — CDX index

**Endpoint** (probed): `GET https://arquivo.pt/wayback/cdx`

pywb-backed CDX(J) server (OpenAPI:
`https://arquivo.pt/wayback/cdx/api-docs/v3`; spec repo
`github.com/arquivo/cdxj-open-api`). Same parameter family as pywb/CC
but with Arquivo-specific quirks verified live below.

| Param | Values / notes (verified) |
|---|---|
| `url` *(required, the only required param)* | Host, host+path prefix, or exact URL. Trailing `*` ⇒ prefix; leading `*.` ⇒ domain. Missing ⇒ `400 {"message": "The \"url\" param is required"}` (probed). |
| `matchType` | `exact` (default), `prefix`, `host`, `domain`. Probed: `matchType=domain` with `url=example.com` returned the same oldest-first rows as the prefix query. |
| `output` | `json` ⇒ NDJSON (`text/x-ndjson`) — **use this**. Default `cdxj` ⇒ `text/x-cdxj` lines `{urlkey} {timestamp} {json}` (probed). `text`, `link` also exist; do not use. |
| `filter` *(repeatable, AND)* | pywb syntax `field:[!][=‖~]expr`: bare = **substring**, `=` = exact, `~` = regex (anchored at start), `!` negates. Fields: `status`, `mime`, `url`, `digest`, `collection`, … **Critical:** the status field is `status`, *not* Wayback's `statuscode` — `filter=statuscode:200` still returned rows in probing (unknown-field filters appear lenient), but spec it as `status`. Bare `filter=mime:javascript` is a substring match and matched `text/javascript`, `application/javascript`, `application/x-javascript` (all probed). Bare `filter=mime:.*javascript.*` (without `~`) behaved as a *literal substring* and returned **unfiltered** HTML rows with an added `"is_fuzzy":"1"` field (probed) — never send regex without `~`. |
| `fl` / `fields` | Comma list restricting output fields (probed: `fl=url,timestamp` returns only those keys). `fields` is the documented name; `fl` is an accepted alias. For JS discovery request `url,timestamp,mime,status,digest` (skip `filename/offset/length` — replay does not need them). |
| `from` / `to` | `^\d{1,14}$`, inclusive; short values padded down/up (`from=2014` ⇒ `20140101000000`; `to=2014` ⇒ `20141231235959`). Probed with both `2026` and `20260901`. |
| `limit` | Positive int, **default 100**, max 100000 (docs). Probed `limit=100000` on `example.com` JS returned all 7 rows in 8.2 s. **Always send an explicit limit** (one third-party client reports the no-limit stream can hang/empty — see §8). |
| `sort` / `closest` | `sort=reverse` ⇒ newest-first (probed on exact URL: `20261102214434` before `20261003211011`). Docs: recommended only for `exact` queries; reversing a large prefix set is slow. `closest={ts}` implies closest-sort. |
| `collapseTime` | Int N: collapse consecutive same-status captures sharing first N timestamp digits, keep first. `collapseTime=8` ⇒ ≤1/day (probed: returned daily-spaced rows). Optional row-volume reducer; see §2.1. There is **no** `collapse` param (probed: `collapse=digest` was ignored, rows duplicated). |
| `resolveRevisits` | `true` adds `orig.length/orig.offset/orig.filename` (`"-"` if unresolvable) and fills revisit `mime/status` from the original (probed). Only relevant if exact replay of a revisit capture misbehaves — see §3.1. |
| `page` / `pageSize` / `showNumPages` / `showPagedIndex` | **Ignored on Arquivo** (probed: `page=2`, `offset=3` returned byte-identical first page). Arquivo's index is a folder of CDXJ files, not a paginated ZipNum index. Do not build pagination on these. |

**Response shape (probed, `output=json`)** — NDJSON, one JSON object per
line, **oldest-first by default**, no header line, no `Link` pagination
headers observed. A full page is detectable only as
`rows_returned == limit` (then the result may be truncated; re-query
with a narrower `from/to` window). No-match ⇒ `HTTP 200`, **zero-byte
body** (probed twice). Optional extra fields appear on some rows
(`metadata` JSON string on newer collections, `is_fuzzy` on fuzzy
matches) — parse defensively, ignore unknowns.

```json
{"urlkey": "com,example)/s.js", "timestamp": "20260929094219", "url": "https://example.com/s.js", "mime": "text/javascript", "status": "200", "digest": "FCO2UR7MKNWGLPGSPEKORERQAY4NEUEB", "length": "2170", "offset": "1122803", "filename": "save-merged-p106.arquivo.pt-20260929170608-9OVOFC36CG.warc.gz", "collection": "SAWP5", "source": "cdx_folder:SAWP5.cdxj", "source-coll": "cdx_folder"}
{"urlkey": "org,mozilla)/__utm.js", "timestamp": "20080215024905", "url": "http://www.mozilla.org/__utm.js", "mime": "application/x-javascript", "status": "200", "digest": "STO2UR73HPGKWYLTCDWCQL5DKSYS23PJ", "length": "5257", "offset": "48334583", "filename": "IAH-20080215023724-07750-T1.arc.gz", "collection": "AWP1", "source": "cdx_folder:AWP1-20.cdxj", "source-coll": "cdx_folder"}
```

Notes on fields:

- `digest`: base32 SHA-1 for most rows, but newer collections emit
  `sha256:<hex>` (probed: `"digest": "sha256:535ef2c3…"`). Dedupe on the
  raw string; never assume one encoding (cross-source digest equality
  with Wayback/CC will rarely hold — dedupe *within* a source query).
- `timestamp`: usually 14 digits; docs note some older records have
  fewer (e.g. `200011091615`). Route through the existing
  `normalize_timestamp` equivalent (accept 14-digit; decide explicitly
  whether to left-pad shorter values — lexicographic compare breaks
  otherwise).
- `status` may be **absent** on `warc/revisit` rows (`mime:
  "warc/revisit"`). Treat missing status as non-200 (skip) unless
  `resolveRevisits=true` filled it in.
- `url` may contain userinfo: `http://user:pass@example.com/` (probed,
  repeated). Must be stripped before scope/store/replay (§6) — reuse
  `canonicalize_original`.
- Headers (probed): `content-type: text/x-ndjson`,
  `cache-control: max-age=300, public, must-revalidate`,
  `access-control-allow-origin: *`, `server: Apache` behind Caddy.
  No `x-ratelimit-*` headers observed on CDX responses during probing
  (a third party reports seeing an `x-ratelimit-policy: 250;w=60`
  header; treat rate headers as opportunistic, §5).

### 1.2 Arquivo.pt — replay (fetch)

**Shape** (probed): `GET https://arquivo.pt/wayback/{ts}{modifier}/{original}`

| Modifier | Behaviour (probed on `example.com/s.js@20260929094219`) |
|---|---|
| `id_` | **Use this.** `HTTP 200`, `content-type: text/javascript; charset=utf-8`, body = raw original bytes (2153 B, clean JS, no banner/shim). |
| `if_` | Avoid: same capture but body prefixed with a wombat JS shim (`var _____WB$wombat$assign$function_____ …`, 2917 B). Poison for secret hunting (false surface + noise). |
| *(none)* | Avoid: `200 text/html` viewer page (8563 B, `wbinfo` bootstrap + GTM). Not the payload. |
| `mp_` | Appears in `Link: rel="memento"`; not probed as a fetch — do not use. |

Replay response headers (probed): `link:` with `rel="original"`,
`rel="timegate"`, `rel="timemap"`, `rel="memento"`; `memento-datetime:`;
`x-archive-orig-*` provenance headers. Useful for logging; not needed
for hunting.

**Nearest-capture redirect (probed, important):** requesting a
timestamp with no exact capture for that URL does **not** 404 — it
`307`s to the nearest capture, still on `arquivo.pt`:

```
GET https://arquivo.pt/wayback/19990101000000id_/https://example.com/s.js
→ HTTP/2 307, location: https://arquivo.pt/wayback/20260929094219id_/https://example.com/s.js
```

Consequences: (a) follow redirects manually with the same host-pinning
as Wayback (max 5 hops, `arquivo.pt` only); (b) after following, the
served timestamp may differ from the requested one — record the
*final* timestamp (parse it back out of the final URL) or the finding
provenance will lie; (c) a 307 to a far-away capture is arguably
"useful" (nearest available JS) but must not silently substitute —
log `requested_ts → served_ts`. Truly unknown host/URL ⇒ `404` with an
HTML "not archived" page (probed, 4939 B HTML) — treat any non-200
replay as failure, never hunt the error body.

**Userinfo in replay:** `…id_/http://user:pass@example.com/s.js`
returned the same 200 bytes as the clean URL (probed). Replay tolerates
userinfo, but pscon must still strip it before storing (§6) — do not
let `user:pass@` reach the asset store, logs, or findings.

Also probed: `/noFrame/replay/{ts}id_/{original}` is documented as an
equivalent replay mount (4000 req/min, §5). Prefer `/wayback/…id_/` as
above; treat `/noFrame/` as an unprobed fallback only.

### 1.3 Common Crawl — collections + CDX index

**Collection list** (probed):
`GET https://index.commoncrawl.org/collinfo.json` ⇒ `200
application/json`, newest-first array (~35 KB, 130 collections on
2026-12-13). Headers: `Cache-Control: public, max-age=300`, ETag.
Entry shape:

```json
{"id": "CC-MAIN-2026-47", "name": "November 2026 Index",
 "timegate": "https://index.commoncrawl.org/CC-MAIN-2026-47/",
 "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-47-index",
 "from": "2026-11-06T12:17:38", "to": "2026-11-19T07:53:09"}
```

ID eras (from the probed list): modern `CC-MAIN-YYYY-NN` (NN ≈ ISO
week; ~monthly 2020+, sparser 2022–2023), `CC-MAIN-2014-*`…`2019-*`
monthly-ish, then `CC-MAIN-2013-48`, `CC-MAIN-2013-20`, `CC-MAIN-2012`,
`CC-MAIN-2009-2010`, `CC-MAIN-2008-2009`. Always drive queries off
`collinfo.json` `cdx-api` + `from/to` — never synthesize IDs (the
week-number suffix is not predictable from the calendar).

**Index endpoint** (probed):
`GET https://index.commoncrawl.org/{collection}-index?…`

| Param | Values / notes (verified) |
|---|---|
| `url` *(required)* | Exact URL, `{host}/{path}/*` prefix, `{host}/*`, or `*.{host}/*` domain form. Probed: `www.mozilla.org/*` and `*.mozilla.org/*` returned identical pages; `www.mozilla.org/*.js` returned 404 **No Captures** (no suffix matching — the `*` is a path-prefix wildcard only, it does not glob extensions). Missing ⇒ `400 {"message": "The \"url\" param is required"}` (probed). Unknown collection ⇒ `404 "\"No index found for collection 'CC-MAIN-2099-99'\""` (probed, JSON string body). |
| `output=json` | NDJSON rows (`text/x-ndjson`). Default output is CDXJ text lines — always send `output=json`. |
| `fl` | Probed field list: `url,timestamp,mime,mime-detected,status,digest,filename,offset,length`. All are strings (`offset`/`length` included). `urlkey` also exists (docs example) but is not needed. Request exactly the fields the fetcher needs; keep `filename,offset,length` — they *are* the fetch address. |
| `filter` *(repeatable, AND)* | **pywb semantics, different from Wayback**: bare = **substring** (`filter=status:20` would match `200,201,204…` — always use exact, see below), `=field:value` exact, `~field:regex` regex anchored at start, `!` negation. Probed positive: `filter==mime:text/html` and `filter=~url:.*get-started.*` on an exact-URL query returned the expected rows; `filter=status:201` on a 200-only URL correctly 404'd. |
| `limit` | **Counts index blocks/pages, not reliably rows.** Probed: `limit=3` on a prefix query returned **5 rows**; `limit=2` returned 2 rows (block-boundary dependent). Non-integer ⇒ `500 {"message": "Internal Error: invalid literal for int() with base 10: 'abc'"}` (probed — a *permanent* caller bug surfacing as 500; do not retry blindly, §4). |
| `page` | Zero-based page into the paginated ZipNum-style result. Page size is server-chosen (default `pageSize: 1` **block** ≈ up to ~3000 index lines per block/page — probed pages held 204 … 5783 rows). Out-of-range ⇒ `400 {"message": "Page 99 invalid: First Page is 0, Last Page is 0"}` (probed). |
| `pageSize` | Blocks per page (probed: `pageSize=5&showNumPages=true` ⇒ `{"pages":1,"pageSize":5,"blocks":5}`). |
| `showNumPages=true` | Returns a single `{"pages":N,"pageSize":B,"blocks":K}` object instead of rows — **but blocks/pages do not reflect `filter`** (probed: identical `{"pages":5,"pageSize":1,"blocks":5}` for no filter, `status:200`, `mime` filters on `www.mozilla.org/*` in CC-MAIN-2024-10). Use it only as a cheap "is this host present at all / how big" probe, never as a filtered-count oracle. |
| `from` / `to` | pywb-standard (≤14 digits, padded). Probed `from=2020&to=2021` on an exact miss — inconclusive beyond "accepted". Within one monthly collection the range is narrow anyway; prefer collection selection (§2.2). |
| `sort` / `closest` / `matchType` | pywb-standard (`exact`/`prefix`/`host`/`domain`; wildcards equivalent). Not separately probed on CC beyond wildcard forms above; prefer the wildcard `url` forms. |

**Response shape (probed)** — NDJSON rows, URL-sorted (SURT order)
within a page, `HTTP 200 text/x-ndjson`, chunked. **No-match is
`HTTP 404`**, not an empty 200: `{"message": "No Captures found for:
{url}"}` (probed; the echoed URL is truncated to the host root for
prefix+filter misses, e.g. `No Captures found for: www.mozilla.org/`).
This 404 is the normal "no (filtered) captures in this collection"
signal — see §2.2 for why it fires so often for JS mime filters.

```json
{"url": "https://www.mozilla.org/2004/em-rdf", "timestamp": "20240229083215", "mime": "text/html", "mime-detected": "text/html", "status": "200", "digest": "2W5LD2RMTYPT65P725WRCL6KWZHSM4P3", "filename": "crawl-data/CC-MAIN-2024-10/segments/1707947474795.48/warc/CC-MAIN-20240229071243-20240229101243-00044.warc.gz", "offset": "886908137", "length": "1464"}
{"url": "https://cdn.jsdelivr.net/g/lightgallery,lg-autoplay,lg-fullscreen,lg-hash,lg-pager,lg-share,lg-thumbnail,lg-video,lg-zoom", "timestamp": "20251009020630", "mime": "application/javascript", "mime-detected": "application/javascript", "status": "200", "digest": "RPPCUL3L4DYFIO4OOC74O3WJVZOHLWMH", "filename": "crawl-data/CC-MAIN-2025-43/segments/1759648358353.67/warc/CC-MAIN-20251009004034-20251009034034-00906.warc.gz", "offset": "167438374", "length": "12941"}
```

Field notes: `digest` = base32 SHA-1 of payload (matches
`WARC-Payload-Digest: sha1:…`). `status` may be `"-"`-style revisit
marker in principle (pywb docs; revisit rows carry `mime:
warc/revisit`) — filter `status:200` server-side *and* re-check
client-side. `mime` = as sent by origin; `mime-detected` = sniffed.
Both matter for JS selection (§2.2). Rows can include crawl-diagnostic
records (robots.txt / redirect diagnostics with `filename` under
`crawldiagnostics/` / `robotstxt/` — probed) — the `status:200` filter
plus client-side JS check drops them.

### 1.4 Common Crawl — data fetch (no replay endpoint)

**Shape** (probed end-to-end): ranged GET against S3 via CloudFront,

```
GET https://data.commoncrawl.org/{filename}
Range: bytes={offset}-{offset+length-1}
→ HTTP/2 206, content-type: application/octet-stream,
  server: AmazonS3 (via CloudFront), bytes == length, gzip magic 1f 8b
```

`{filename}` comes verbatim from the CDX row (already includes the
`crawl-data/…` prefix — do not prepend another). The ranged body is
exactly one gzip member = one WARC record. Full parse contract in
§3.2. Error shapes probed: missing key ⇒ `404` S3 XML
`<Error><Code>NoSuchKey</Code>…`; out-of-range ⇒ `416` (`content-range:
bytes */{size}`, body `<html><body>Sorry, invalid request</body></html>`);
overload ⇒ `503` (278-byte body, retryable, §4/§5).

---

## 2. Discovery strategy for a target host

General rules for both sources (mirror `discover_js`):

- Query the **www-stripped apex prefix** (`example.com/*`) for the apex
  case, plus the exact target host prefix if the target is a subdomain
  (`www.mozilla.org/*` when the target host is `www.mozilla.org`).
  Prefix/domain answers run wider than the pattern (scheme/`www`
  folding, subdomains) — the per-row host-tree check
  (`host_belongs` against the *target* host, then `scope.is_allowed`
  before fetch) is authoritative. Never fetch an out-of-tree original.
- **No server-side collapse** that keeps the oldest capture. Selection
  runs client-side over merged rows via the shared `rank_candidates`
  (keep ≤ `recon.historical_versions_per_url` (default 2) distinct
  digests per cache-buster-stripped URL group, score sort, cap), exactly
  like `select_snapshots`; cross-source (group,digest) dedupe is applied
  afterwards by the scan-level global merge in `scan.rs`.
  Fetching is in global rank order; only payloads actually hunted
  consume the shared cap (payload gate rejects non-JS bodies first).
- Two shapes per window/collection (cheap filtered + unfiltered with
  client filter) — see per-source params below. Merge, dedupe rows by
  `(url, timestamp, digest)`.
- Early-stop: once the newest windows/collections yield distinct
  canonical JS URLs ≥ `max(4 × discovery pool, 500)`, stop descending.
  With CC the budget is
  collections × pages — bound total index requests explicitly (§5).

### 2.1 Arquivo.pt

Recommended query (one per two-year window, newest window first —
reuse `year_windows`/`WINDOW_BOUNDARIES`):

```
Shape M (mime-filtered, cheap):
  url={base}/*&output=json
  &filter=status:200&filter=mime:javascript
  &from={wfrom}&to={wto}&limit=10000
  &fl=url,timestamp,mime,status,digest

Shape X (extension, unfiltered mime):
  url={base}/*&output=json&filter=status:200
  &from={wfrom}&to={wto}&limit=10000
  &fl=url,timestamp,mime,status,digest
  → client-side: is_js_row (mime contains javascript/ecmascript OR
    path ends .js/.mjs/.cjs/.jsx, query stripped) — reuse existing fn
```

- `filter=mime:javascript` is a **substring** match (pywb semantics,
  verified: it matched `application/x-javascript` on mozilla.org).
  Do **not** copy Wayback's `mimetype:.*[Jj]avascript.*` regex form —
  without the `~` modifier Arquivo treated `.*javascript.*` as a
  literal substring and returned unfiltered rows (`is_fuzzy:1`).
  The correct regex form would be `filter=~mime:.*javascript.*` if
  ever needed; the bare substring is sufficient and cheaper.
- `filter=status:200`: status is a 3-digit string; substring `200`
  can only match `200` among real codes (`1200` does not occur), but
  prefer exact `filter==status:200` for clarity/safety. Either works;
  re-check client-side regardless.
- **Limit & completeness:** default limit is 100 — always send one.
  `limit=10000` matches the documented recommended ceiling
  (100000 max; third parties use 10000). If a window returns exactly
  `limit` rows, treat it as **truncated**: split the window
  (year → half-year → …) and re-query, rather than paging (no paging
  exists). Cap total Arquivo CDX requests per scan (windows × 2 shapes
  ≈ ≤32 for 1996–2026 at 2-year windows; far under the 250/min budget,
  §5, but still bound it).
- **Newest-first:** default order is oldest-first. Options: (a) merge
  all windows and select client-side (Wayback approach — simplest,
  robust); (b) `sort=reverse` per window (docs warn it is slow for
  large prefix sets; probed fast only on an exact URL). Prefer (a);
  optionally use `sort=reverse` + small limit for an exact-URL
  "latest capture of this known JS file" fast path.
- `collapseTime` (e.g. `8` = daily) is a legitimate volume reducer for
  the unfiltered shape on chatty hosts, at the cost of possibly
  dropping the newest capture of a URL captured twice in a day with
  different bytes. Skip it initially; add only if row volume forces it.
- Timing (probed): small queries 0.5–2 s; `www.mozilla.org/*` mime
  query 18.8 s (first) / 44.9 s (exact-mime variant); one
  `mime:text/javascript` prefix probe **timed out at 60 s** with zero
  bytes. Budget a generous per-request timeout (120 s, like Wayback
  CDX) and treat timeouts as retryable-then-skip (§4). Mime-filtered
  prefix scans are the slow shape — the window split is what keeps
  them tractable.

### 2.2 Common Crawl

**Collection selection from `from_year..to_year`** (mirror the Wayback
year-window idea, but collections are the unit):

1. Fetch `collinfo.json` once per scan (cache it; §5). Parse
   `id`, `cdx-api`, `from`, `to` (ISO timestamps).
2. Select collections whose `[from,to]` interval **overlaps**
   `[from_year-01-01, to_year-12-31]`, newest first.
3. Walk newest→oldest. Stop when: distinct canonical JS URLs ≥
   `max(4 × discovery pool, 500)` (early-stop threshold), or a request budget
   (`max_cc_index_requests`) is exhausted, or collections run out.
   404s (no captures / no filtered captures) are cheap confirmations,
   not failures — but each still costs a request; the budget is the
   control.

Year-collapse warning: pre-2014 collections are few and wide
(`CC-MAIN-2012` spans Jan–Jun 2012; `2009-2010` spans 14 months).
Overlap-selection handles this correctly; do not try to map years to
week suffixes.

**Per-collection discovery** — two shapes, mirroring §2.1:

```
Shape M (mime-filtered):
  url={host}/*&output=json&fl=url,timestamp,mime,mime-detected,status,digest,filename,offset,length
  &filter==status:200&filter=mime:javascript
  &page=0..pages-1 as needed (see pagination below)

Shape X (unfiltered, client-side JS filter):
  url={host}/*&output=json&fl=…(same)…
  &filter==status:200&page=0..
  → client-side is_js_row over url/mime/mime-detected
```

Host form: use the exact target host (`www.mozilla.org/*`) and, when
the target is an apex, also `{apex}/*` (CC prefix matching does not
fold `www` the way Arquivo/Wayback do — `*.{host}/*` domain form was
probed to return the same www rows, so `*.example.com/*` is a valid
single-query alternative for apex targets; verify per-host, then
host-tree-filter client-side anyway).

**Why Shape M 404s so often (the parent's mozilla observation,
explained + bounded):** in CC-MAIN-2024-10, `www.mozilla.org/*` with
`filter=status:200&filter=mime:javascript` (and
`mime:application/javascript`, `mime-detected:…`, regex variants)
deterministically returned `404 No Captures found for:
www.mozilla.org/` — **while a full unfiltered page walk of the same
collection (5783 rows over pages 0–4) contained zero JS rows**.
Common Crawl simply did not crawl mozilla.org JS assets into that
collection (HTML-heavy crawl; JS largely served from separate CDN
hosts / not fetched as standalone captures). The same mime filter
*does* work where JS captures exist (probed positive control:
`cdn.jsdelivr.net/*` + `filter=mime:javascript` / `=mime:…` /
`mime-detected:…` all returned the JS rows; spelling matters —
`filter=mime:text/javascript` 404'd there because the rows' mime is
`application/javascript`, while substring `mime:javascript` matched).

Rules that follow:

- **404 on a mime-filtered query ≠ "server broken" and ≠ "no JS ever"**
  — it means "no captures matching filter in this collection (within
  the blocks the server scanned)". Record it as an empty collection
  result and move on. Do not retry the identical filtered query
  expecting a different answer (the 404 was deterministic; only
  502/504/503 interleave, §4).
- **Never trust `showNumPages` under filters** (probed identical
  blocks with/without filters). If you need a cheap presence check,
  `showNumPages` unfiltered tells you the host exists in the
  collection; the mime question is answered only by fetching rows.
- **Bound Shape X page walks hard.** A page is up to ~3000 blocks-lines
  (probed 204…5783 rows/page; mozilla 2024-10 = 5 pages ≈ 5.8k rows
  for one collection). Default: walk at most `max_cc_pages_per_collection`
  (suggest 2) pages per collection in Shape X, newest collections
  first, stopping as soon as the distinct-URL early-stop trips (≥
  `max(4 × discovery pool, 500)` distinct canonical JS URLs). For huge
  hosts this samples the SURT-sorted head of the host (alphabetical
  path order, **not** newest-first) — acceptable as a fallback shape;
  Shape M is the precise one where it returns rows.
- **Pagination mechanics:** pages are `&page=0,1,2,…`. There is no
  cursor. `limit` counts blocks (probed `limit=3` ⇒ 5 rows), so do not
  use `limit` as a row cap — use `page` walks + client-side row
  counting, and treat `400 Page N invalid` as end-of-pages. Cache
  pages by `(collection, url-pattern, filters, page)`.
- **Spelling:** send `filter=mime:javascript` (substring) — it covers
  `application/javascript`, `text/javascript`,
  `application/x-javascript`. Also run Shape X's client filter over
  `mime-detected` (JS served as `text/plain` with detected JS, and
  vice versa). Client-side `is_js_row` for CC:
  `mime`/`mime-detected` contains `javascript`/`ecmascript`, **or**
  URL path (query stripped, lowercased) ends `.js/.mjs/.cjs/.jsx`.
  Note jsdelivr-style URLs (`/npm/@algolia/autocomplete-js`,
  `/g/lightgallery,…`) have no `.js` suffix — mime fields are the
  primary signal; extension is the fallback. This differs from a
  pure-extension filter and must be implemented as OR.
- **Exact-URL fast path:** for already-known JS URLs (e.g. from
  live-crawl asset discovery in earlier scan stages), an exact
  `url={host}{path}` query per collection is cheap and precise
  (probed shape). Use it to backfill history for known files before
  falling back to prefix scans.

---

## 3. Fetch / replay mechanics

### 3.1 Arquivo.pt fetch contract

```
GET https://arquivo.pt/wayback/{14-digit-ts}id_/{canonical-original}
→ follow ≤5 redirects manually; every hop HTTPS + host == arquivo.pt
→ require final HTTP 200; read capped at max_body_bytes
→ if capped/truncated: refuse (do not hunt partial) — same rule as Wayback
→ decode lossy UTF-8 for the hunter (same as fetch_snapshot)
```

- Build `{original}` from the **canonicalized** URL (userinfo/fragment
  stripped, host lowercased) — reuse `canonicalize_original`. The
  replay tolerates userinfo but pscon must strip it anyway (§6).
- After redirects, extract the served timestamp from the final URL
  path (`/wayback/(\d{14})id_/`) and store that as the snapshot
  timestamp; log `requested → served` when they differ (nearest-capture
  307, §1.2). If the final URL does not parse back, keep the requested
  ts and log a warning.
- Empty 200 body ⇒ treat as failure/retry-once (mirror Wayback);
  HTML error page with 200 ⇒ the `looks_like_interstitial`-style guard
  applies (leading `<!doctype`/`<html` ⇒ reject). Arquivo's true-miss
  is a 404 HTML page, so a JS-looking 200 is normally genuine.
- Revisit rows (`mime: warc/revisit`, missing status): replay by
  `(ts,url)` normally still resolves server-side in pywb archives;
  if selection already filtered them out via missing status, no
  special handling is needed. Only if revisits prove common in the
  wild, re-query with `resolveRevisits=true` and key selection off the
  filled `mime/status`.

### 3.2 Common Crawl fetch contract (WARC parsing)

```
1. Ranged GET https://data.commoncrawl.org/{filename}
   Range: bytes={offset}-{offset+length-1}   (offset/length as u64 from the row)
   → require 206 (a 200 means Range was ignored — refuse; body would be huge)
   → cap the transfer at length (+ small slack); if body < length bytes → failure
2. Gunzip the single-member gzip (the ranged slice is exactly one WARC record).
   → decompressed bytes must start with "WARC/"
3. Parse WARC header block: lines until the first blank line (CRLF CRLF).
   → Content-Length: N  (block length), Content-Type: application/http; msgtype=response
   → verify WARC-Target-URI host-tree/scope again against the *selected* snapshot
     (defense in depth: the row already passed, but the record is authoritative)
   → remaining block = exactly Content-Length bytes; ignore any trailing CRLF padding
4. Parse inner HTTP response from the block:
   → status line "HTTP/1.1 200 …" (require 200; index said 200, verify anyway)
   → headers until blank line; payload framing:
       a. Content-Length present → payload = next Content-Length bytes
       b. Transfer-Encoding: chunked → dechunk (defensive; not observed, §3.3)
       c. neither → payload = rest of block
   → Content-Encoding: decode gzip/br/deflate/zstd IF present on the inner
     response (defensive; see §3.3 — observed records store identity payloads
     despite misleading crawler headers)
5. Payload bytes → lossy UTF-8 string for the hunter; refuse if the
   *decompressed payload* exceeds max_body_bytes (cap after step 4,
   never hunt a prefix). Also refuse if the gzip/WARC layer was truncated.
```

Probed reference record (jsDelivr JS, CC-MAIN-2025-43) — offsets/lengths
from its CDX row; inner payload is plain JS:

```
WARC/1.0\r\n
WARC-Type: response\r\n
WARC-Date: 2025-10-09T02:06:30Z\r\n
Content-Length: 50827\r\n
Content-Type: application/http; msgtype=response\r\n
WARC-Target-URI: https://cdn.jsdelivr.net/g/lightgallery,…\r\n
WARC-Payload-Digest: sha1:RPPCUL3L4DYFIO4OOC74O3WJVZOHLWMH\r\n
WARC-Identified-Payload-Type: application/javascript\r\n
\r\n
HTTP/1.1 200 \r\n
content-type: application/javascript; charset=utf-8\r\n
X-Crawler-content-length: 12186\r\n
Content-Length: 49696\r\n
X-Crawler-content-encoding: br\r\n
…\r\n
\r\n
<49696 bytes plain JS> \r\n\r\n   ← WARC record trailer padding, NOT part of payload
```

**Framing arithmetic (verified on 2 records):** decompressed record =
WARC headers + block; `block_len_in_file == Content-Length + 4`
(trailing `\r\n\r\n` WARC trailer). Inner payload region =
`Content-Length(inner) + 4` trailer bytes. So: slice the block by the
*WARC* Content-Length first, then slice the payload by the *inner*
Content-Length; never hunt the trailing CRLFs (harmless if included,
but exact slicing keeps size caps honest).

**Digest check (optional but cheap):** `WARC-Payload-Digest: sha1:{base32}`
must equal the CDX row `digest` for the payload bytes. On mismatch,
log + skip (index/record skew) rather than hunting unidentified
content. (SHA-1 here is provenance, not security.)

Other record types: `warcinfo`, `request`, `revisit`, diagnostics.
Select only `WARC-Type: response` with `Content-Type:
application/http; msgtype=response`. For `revisit` records there is no
payload to hunt — skip at selection (status/mime filters should have
already excluded them).

### 3.3 The encoding trap (verified — read before coding the decoder)

Both probed records carry `X-Crawler-content-encoding: br` / `gzip`
and `X-Crawler-content-length` **smaller** than the inner
`Content-Length` — yet the stored inner payload is **identity**
(plain JS / plain HTML, length == inner Content-Length). CCBot
decompresses during crawl and records the *original* transfer
encoding/length in `X-Crawler-*` headers only. Therefore:

- Decode inner payload by inner `Content-Encoding` **only**. In the
  observed corpus there is no inner `Content-Encoding` header at all,
  and the bytes are plain — hunting them directly is correct.
- **Never** brotli/gzip-decode based on `X-Crawler-content-encoding`.
  Doing so corrupts/truncates real captures.
- Keep the defensive decoder (chunked + Content-Encoding: gzip/br/
  deflate/zstd) for older/other crawls where identity storage may not
  hold — but gate it strictly on the inner headers, and if a decode
  fails, fail the snapshot (do not hunt partial decodes).
- `Transfer-Encoding: chunked` was **not** observed in stored records
  (payloads are Content-Length framed); handle it defensively as in
  §3.2 step 4b because pywb/CCBot versions vary.

---

## 4. Failure taxonomy → code action

Status semantics differ per source (Arquivo 200-empty = no match;
CC 404 = no match). Map explicitly; never collapse "empty" and
"error" — the Wayback code's discipline (explicit error when nothing
was retrieved but windows failed) must carry over.

### 4.1 Arquivo.pt

| Observation | Meaning | Action |
|---|---|---|
| `200`, zero-byte body (CDX) | No captures match (probed) | Empty result for that window/shape. Not an error. |
| `200` NDJSON, rows | Matches | Parse per line; skip malformed lines with a debug log (one bad line must not kill the window). |
| `200` with `limit` rows exactly | Possibly truncated | Mark window incomplete; split window and re-query (§2.1). If all windows incomplete and nothing selected → explicit error (mirror Wayback). |
| `200` HTML body on CDX | Interstitial/WAF (not observed; Wayback analogue) | Retryable (bounded, backoff). |
| `400 {"message": "The \"url\" param is required"}` (probed) | Caller bug | Permanent: log error, fail this source's discovery, do not retry. (pscon always sends `url`, so this indicates a code bug.) |
| `404` (replay, probed HTML page) | Capture/URL unknown to Arquivo | Permanent for that snapshot: skip, log, move to next pool entry. Never hunt the 404 HTML. |
| `307` on replay (probed) | Nearest-capture substitution | Follow (host-pinned); record served ts; log substitution. |
| `408/425/429/5xx`, timeout, conn reset | Transient overload | Retry with backoff (e.g. 3 attempts: ~3 s/6 s/12 s, mirroring `cdx_backoff`), then fail that window/snapshot. Honour `Retry-After` if present (not observed, but cheap to support). |
| Body larger than cap | Oversized capture | Refuse snapshot (do not hunt prefix). For CDX pages, mark incomplete. |

### 4.2 Common Crawl

| Observation | Meaning | Action |
|---|---|---|
| `200` NDJSON rows (index) | Matches in this collection/page | Parse; malformed line ⇒ skip line. |
| `404 {"message":"No Captures found for: …"}` (index, probed) | No (filtered) captures in this collection | **Normal empty.** Advance to next collection/page. Do not retry identical query. |
| `404 "No index found for collection '…'"` (probed) | Bad/stale collection ID | Permanent config error: log, drop collection. Should not happen if IDs come from `collinfo.json`. |
| `400 {"message":"The \"url\" param is required"}` / `400 Page N invalid…` (probed) | Caller bug / end of pages | Permanent for that query; page-invalid ⇒ stop paging that query (normal termination, not an error). |
| `500 {"message":"Internal Error: invalid literal…"}` (probed, bad `limit`) | Caller bug surfaced as 500 | Permanent: log, abort that query shape. Never send non-integer `limit`/`page`. Distinguish from gateway 5xx by body (`application/json` + `Internal Error`) vs nginx HTML. |
| `502` / `504` nginx HTML (index, **frequent** — probed repeatedly, sometimes 5 in a row) | Index backend overload/timeout (often global, not your fault) | Retryable with real backoff (≥3 s, growing; up to ~5 attempts then skip collection). Record as failed collection, continue walk. Do **not** hammer: CC FAQ explicitly asks for sleeps between calls (§5). |
| `503` (data host, probed; also index per FAQ) | S3/CloudFront backpressure / rate limit | Retryable: wait ≥10 s between retries (CC guidance), bounded attempts (e.g. 3–4), then skip snapshot. Tight retry loops are the abuse pattern CC blocks. |
| `206` short body / gzip error / WARC parse error | Truncated or corrupt slice | Permanent for that snapshot (log offset/length/filename). Do not hunt. |
| `200` instead of `206` on data GET | Range ignored (proxy/host misconfig) | Refuse: body is a whole multi-GB file prefix. Abort snapshot. |
| `404 NoSuchKey` XML / `416` (data, probed) | Bad filename/offset from index skew | Permanent for that snapshot: log, skip. |
| Inner HTTP status ≠ 200 in WARC | Index/record skew | Skip snapshot (log inner status). |
| Payload digest ≠ row digest | Skew/corruption | Skip snapshot (log). |

Cross-source rule (from Wayback): if *every* window/collection failed
(retryable-exhausted) and zero rows were retrieved, surface an explicit
discovery error for that source (logged, scan continues) — never
report it as "no captures".

---

## 5. Rate limits, etiquette, caching

### 5.1 Arquivo.pt (documented, strict)

First-party limits (wiki `arquivo/pwa-technologies/APIs`, probed
2026-12-13; corroborated by OSINTtools/dados.gov.pt listings):

- CDX server: **250 requests / 60 s per IP** → `429` on excess.
- Arquivo API (text/URL search): 250/60 s per IP. Memento/image: 400/60 s.
- Replay mounts (`/wayback`, `/noFrame/replay`): **4000 / 60 s per IP**.
- **"IP addresses that exceed these limits will be permanently
  blocked."** (verbatim policy). This is the sharpest penalty of the
  three sources — Wayback/CC blocks are temporary by comparison.

Engineering consequences (pscon is a *bounded* client and already
mostly compliant — make it explicit):

- Dedicated, token-bucket-limited client per source: Arquivo CDX
  ≤ ~4 req/s sustained (≪250/min), replay ≤ ~10/s. In practice pscon
  issues ≤32 CDX + ≤cap replay requests per scan, so a simple
  concurrency-1 (CDX) / small-concurrency (replay) gate plus the
  global request budget suffices. Do **not** run Arquivo CDX
  concurrently with Wayback CDX windows at full blast from one IP
  without a combined budget.
- On `429`: stop immediately for a cooldown (≥60 s), fail the current
  window/snapshot, log loudly. **Never retry-storm a 429** —
  permanent-block risk outweighs one scan's completeness.
- No API key; identify with a proper `User-Agent` (existing config UA
  is fine; include a contact/project token per RFC 9110 politeness).
- Caching: CDX responses carry `Cache-Control: max-age=300` — an
  in-process TTL cache keyed by full query URL (5 min) is safe and
  matches server intent. Replay bodies are immutable per
  `(ts,url)` — cache by `(original, served_ts)` for the process
  lifetime. Persist nothing across scans in v1.

### 5.2 Common Crawl (undocumented numbers, strict etiquette)

No numeric limit is published. Governing guidance (CC FAQ + status
blog, fetched 2026-12-13):

- Index server is "frequently abused and therefore heavily rate
  limited"; excess ⇒ temporary IP block; **wait 24 h** if blocked.
  `503`s mean slow down. "**Please sleep between calls**, don't run
  multiple threads at once on the same IP, don't use proxy networks,
  use a properly formulated User-Agent."
- Data bucket guidance: small/index requests — stay **below ~10/s**
  combined politeness target (their total capacity is a few thousand
  req/s for *everyone*); on `503`, **never retry in <1 s; back off to
  ≥10 s per retry**. Whole-file downloads may retry ≤1/s; ranged
  single-record fetches may not — back off properly.
- Bulk filtering belongs on the URL Index (Parquet/Athena/Spark) or
  downloadable CDXJ files (`s3://commoncrawl/cc-index/collections/`),
  not the CDX server. pscon's per-host bounded queries are the
  intended CDX use.

Engineering consequences:

- **Serialise CC index requests** (concurrency 1) with a minimum
  inter-request delay (suggest ≥1 s; ≥3 s after any 502/504/503).
  Data ranged GETs: concurrency ≤2, delay ≥1 s, ≥10 s after 503.
  This will feel slow — it is the price of not getting blocked; the
  collection-walk budget (§2.2) keeps scans bounded.
- Respect backpressure globally: if 502/504 rate spikes, pause the CC
  walk and proceed with other sources; resume only within the same
  scan's budget. Never parallel-retry across collections.
- Caching: `collinfo.json` (5 min per its `Cache-Control`) once per
  process. Index pages: cache by `(collection,url,filters,page)` in
  process; 404s are cacheable too (deterministic per collection —
  probed). WARC slices are immutable: cache decoded payloads by
  `(filename,offset,length)` in process. Persist nothing across scans
  in v1.

---

## 6. Scope / host-pinning notes

Applies to both sources; extends the Wayback model
(`is_archive_url`, `host_belongs`, `canonicalize_original`,
`snapshot_in_scope` re-check in `record_archived_snapshot`).

| Source | Fetch hosts allowed (pin exactly) | Original-URL rule |
|---|---|---|
| Arquivo.pt | `arquivo.pt` only, HTTPS only. Initial URL and every redirect hop re-validated (307 nearest-capture hops stay on-host — verify, don't assume). | Canonicalize (strip userinfo/fragment, lowercase host) → must equal target host or be a subdomain (`host_belongs`) → must pass `scope.is_allowed` **before** fetch. Strip userinfo *before* scope/store/logs (rows contain `user:pass@` — probed). |
| Common Crawl (index) | `index.commoncrawl.org` only, HTTPS only. No redirects expected; refuse off-host hops. | CDX row `url` → canonicalize → host-tree + scope check before any data fetch. |
| Common Crawl (data) | `data.commoncrawl.org` only, HTTPS only. `filename` from the row is a *path* on this one host — reject `filename` values containing `://`, leading `/` tricks, or `..` segments before joining (defense against index poisoning). | After WARC unwrap, re-verify `WARC-Target-URI` host-tree/scope matches the selected original (canonical host compare). Mismatch ⇒ skip. |

Additional rules:

- **Userinfo stripping is mandatory and early.** Arquivo rows
  demonstrably carry `http://user:pass@example.com/…`. Canonicalize at
  parse time (reuse `canonicalize_original`); never log, store, or
  embed the raw `url` string with credentials. Note the replay GET
  tolerates userinfo (probed) — that is no excuse to forward it.
  (Also: if the credentials look like real secrets, they are out of
  scope for hunting-by-accident policy — pscon hunts *fetched JS
  bodies*, not index metadata. Do not emit findings from CDX row URLs.)
- **Redirect handling:** manual following only (reqwest
  `Policy::none()`), ≤5 hops, per-hop scheme+host pin as above.
  Arquivo replay legitimately 307s (nearest capture, §1.2) — allowed
  because it stays on `arquivo.pt`. CC index/data: any redirect is
  suspicious — follow at most within the pinned host, else fail.
  Never follow a redirect to the *original* (live target) host: the
  archive client must never become a live-fetch bypass.
- **Scheme:** originals may be `http` or `https` (both occur in rows).
  Canonicalize preserves scheme; scope checks apply to the parsed URL
  either way. Replay/data requests themselves are always HTTPS to the
  archive host.
- **Ports/default-port normalization** comes free from the `url`
  crate via `canonicalize_original` — reuse, don't reimplement.
- **Subdomain policy** is pscon's existing host-tree rule (target host
  + subdomains), enforced client-side regardless of how wide the
  server-side prefix/domain query answered. Arquivo `*.host` and CC
  `*.host/*` queries deliberately over-fetch; filtering is local.

---

## 7. Coverage comparison vs Wayback (what each source uniquely adds)

| Dimension | Wayback (existing) | Arquivo.pt | Common Crawl |
|---|---|---|---|
| Corpus | Largest general web archive; crawl + on-demand save | Portuguese national archive (FCCN); strong .pt + long-tail European/inherited collections (Internet Memory `IAH-*`, `AWP*`, `SAWP*`, `RAQ*`…) | Monthly broad web crawls since 2008; ~130 collections, sample-based (not site-complete) |
| Discovery | One CDX over all time; prefix + mime/extension shapes | One CDX over all time; same shapes; `from/to`/`sort=reverse`/`collapseTime` | Per-collection CDX; must walk collections; mime filters work but sparse collections 404 as "empty" |
| Fetch | `if_` replay (raw-ish) | `id_` replay (verified raw bytes, no shim) | Ranged S3 GET + gzip/WARC/HTTP unwrap (new parser) |
| JS yield (probed) | Baseline | mozilla.org JS from 2008 (`application/x-javascript`) through 2025 — deep history where Wayback may be thin | mozilla.org 2024-10: **zero** JS in 5783 rows; jsDelivr 2025-43: JS present + filtered queries work. Yield is host/collection-lottery. |
| Freshness | Save-now possible | Save-now exists (`/save/now/record`, not recommended for this use) | Fixed monthly snapshots; newest collection ~2–4 weeks behind |
| Failure flavour | 429/5xx + HTML interstitials on 200 | Slow prefix scans, 60 s+ timeouts; empty-200 | **Chronic 502/504 on index**; 503 backpressure on data; 404-as-empty |
| Rate regime | (existing handling) | Hard documented caps + **permanent** IP block | Soft/undocumented; temporary block; strict politeness request |
| Unique add | — | Non-English/.pt long tail; pre-2010 European captures; independent corroboration when Wayback gaps/blocks | Independent crawl vantage (CCBot, no JS execution, robots-obeying); captures Wayback missed and vice-versa; monthly time-series per host; free bulk index files as future fallback |

Net guidance: Arquivo is a **drop-in second source** (same mental
model as Wayback, raw replay). CC is a **best-effort third source**:
valuable when it hits (independent crawl, different retention), but
discovery yield per request is low and the index is flaky — budget it
last, cap it hard, and never let its failures delay or fail the scan.

---

## 8. Risks / open questions for implementers

1. **Arquivo permanent-block risk.** 250 CDX/min/IP with permanent
   bans (§5.1) is the top operational risk. Mitigate: strict request
   budget + serial CDX + 429-cooldown. Open: does the limit count
   replay+CDX together per IP across pscon processes on shared NAT?
   Assume worst case (yes, per-IP global). Consider a config gate
   (`recon.arquivo_enabled` off by default, like Wayback opt-in).
2. **CC index reliability.** 502/504 was the *modal* response during
   probing (multiple 5-in-a-row streaks; `status.commoncrawl.org`
   context: chronic abuse-driven overload). Discovery must degrade
   gracefully: partial walks, skipped collections, scan continues.
   Open: acceptable attempts/walk budget tradeoff (suggest: ≤5
   attempts/query with ≥3 s backoff, ≤40 index requests/scan default).
3. **CC JS sparsity.** Mime-filtered 404s are usually *true empties*
   (verified via full page walk on mozilla). Implementers must resist
   "fixing" this with ever-wider scans; the budget in §2.2 is the
   fix. Open: is Shape X (unfiltered page walk) worth its requests
   beyond 1–2 collections? Recommend: Shape X only when Shape M 404s
   *and* the host is small (showNumPages blocks ≤2).
4. **Arquivo scan latency.** Mime prefix scans took 19–45 s (one 60 s
   timeout). With 2 shapes × ~15 windows worst case, Arquivo discovery
   dominates scan wall-time. Mitigations: distinct-URL early-stop
   threshold (`max(4 × discovery pool, 500)` distinct canonical JS URLs),
   window narrowing on truncation, per-request 120 s timeout with
   window-skip on timeout. Open: measure on a large .pt host before
   tuning caps.
5. **WARC edge cases unobserved:** chunked inner responses, inner
   `Content-Encoding` (non-identity stored payloads) in older
   collections, `warc/revisit` payload resolution, multi-record gzip
   members (ranged slice should be single-record, but verify), and
   HTTP/2 pseudo-responses in very old crawls. The §3.2 contract
   handles these defensively; add fixture tests from real slices
   (the two probed records in §3.2/§3.3 are good golden files —
   re-fetch them during implementation testing).
6. **Digest heterogeneity.** Arquivo mixes base32 SHA-1 and
   `sha256:…` digests (probed). Dedupe within-source on raw strings;
   cross-source dedupe (e.g. Arquivo vs Wayback same content) needs
   payload hashing instead — pscon already stores `sha256` per asset
   (`record_archived_snapshot`), so cross-source dedupe can key off
   fetched-body SHA-256 at hunt time if desired. Keep index-digest
   dedupe per source.
7. **Short timestamps.** Arquivo docs warn of <14-digit timestamps on
   old rows. Decide: reject (current Wayback behaviour) or pad.
   Rejecting is safer for ordering; padding `200011091615` →
   `20001109161500` is also defensible. Either way, test it.
8. **No-limit Arquivo queries.** A third-party client reports
   streaming empty/hanging behaviour without `limit`. Always send
   `limit`; treat a 0-byte 200 *with* an explicit limit as empty,
   and a hang/timeout as retryable (§4.1).
9. **CC `showNumPages`/`limit` semantics** are block-based and
   filter-blind (probed). Any future "estimate then fetch" logic must
   not use them as row counts. Open: ZipNum block size variance
   across collections (page row counts ranged 204–5783) — size caps
   must be byte-based, not row-count-based, for index responses too
   (existing `read_capped` handles this; mark capped index pages
   incomplete, don't parse a truncated last line as a row… actually
   NDJSON lines are independent — a capped page's complete lines are
   usable, the tail line may be partial: drop a non-JSON final line).
10. **Terms posture.** CC data is under CC ToU (research-friendly,
    no redistribution guarantees; crawled content remains origin
    owners'). Arquivo API use is keyless under published rate limits.
    pscon hunts bodies locally and stores findings metadata — keep
    asset storage consistent with existing Wayback practice; flag for
    maintainer/legal review before enabling by default.
11. **Order of work (suggested):** Arquivo first (reuse ~90% of
    Wayback machinery: client pin, canonicalize, select, hunt loop;
    only CDX parse (NDJSON vs JSON-array) + replay URL differ). CC
    second (new WARC fetcher + collection walk + serial politeness
    client). Ship behind the same archive opt-in family
    (`recon.arquivo_enabled`, `recon.commoncrawl_enabled`, both off
    by default) with per-source caps.

Corrections/refinements to the parent's pre-verified facts are folded
into §1–§3 where marked *probed*; headline deltas: Arquivo
`filter=` is pywb-style (bare substring; regex needs `~`; the
`.*javascript.*` bare form silently unfiltered with `is_fuzzy`),
Arquivo status field is `status` (not `statuscode`), Arquivo replay
307-substitutes nearest captures, CC mime-filter 404s on mozilla are
true empties (0 JS in full walk) while the same filter works on
jsDelivr, CC `limit`/`showNumPages` are block-based and
filter-blind, and CC stored WARC payloads are **identity/plain**
despite `X-Crawler-content-encoding: br|gzip` headers.

---

## 9. Sources (probed URLs marked ●)

Probed live 2026-12-13 (curl, pscon-probe UA):

- ● `https://arquivo.pt/wayback/cdx?…` — prefix/domain/exact, `output=json`
  (NDJSON) + default CDXJ, `filter=status/mime` (substring, exact,
  regex-gotcha), `fl=`, `from/to` (year + full-ts), `limit` (incl.
  100000), `sort=reverse`, `collapseTime=8`, `resolveRevisits=true`,
  ignored `page/offset/collapse`, missing-`url` 400, empty-200,
  `example.com` + `www.mozilla.org` + nonexistent host.
- ● `https://arquivo.pt/wayback/{ts}id_/…`, `…if_/…`, `…/{ts}/…` replay;
  userinfo original; 307 nearest-capture; 404 unknown host.
- ● `https://index.commoncrawl.org/collinfo.json` (130 collections).
- ● `https://index.commoncrawl.org/{CC-MAIN-2026-47,2025-43,2024-10,2023-50}-index?…`
  — exact/prefix/domain queries; `filter` (substring/exact `=`/regex
  `~`, status 200/201); `limit` block semantics; `page` walk
  (mozilla 2024-10 pages 0–4, 5783 rows, 0 JS); `showNumPages`
  (filter-blind); `page=99` 400; bad-collection 404; missing-`url`
  400; bad-`limit` 500.
- ● `https://data.commoncrawl.org/…` ranged GETs (206 + gzip/WARC
  unwrap ×2 records: CC-MAIN-2025-43 HTML + jsDelivr JS), range
  0–99, beyond-EOF 416, missing-key 404 XML, 503 backpressure.
- ● Mozilla (Arquivo JS 2008–2025; CC 2024-10 zero-JS walk),
  jsDelivr (CC JS positive controls), example.com (both sources).

Documents:

- Arquivo.pt CDX(J) OpenAPI (official spec repo):
  `https://raw.githubusercontent.com/arquivo/cdxj-open-api/main/openapi.yaml`
  (endpoint `https://arquivo.pt/wayback/cdx`, pywb semantics,
  pagination unsupported on Arquivo, field/error schemas).
- Arquivo wiki, CDX API: `https://github.com/arquivo/pwa-technologies/wiki/URL-search:-CDX-server-API`
- Arquivo wiki, API limits: `https://github.com/arquivo/pwa-technologies/wiki/APIs`
  (250/60 s CDX, 4000/60 s replay, permanent-block warning).
- pywb CDX Server API reference (filter grammar, pagination):
  `https://github.com/commoncrawl/pywb/blob/main/docs/manual/cdxserver_api.rst`
- Common Crawl CDXJ Index doc (fields, ranged-fetch recipe, WARC
  example): `https://commoncrawl.org/cdxj-index`
- Common Crawl FAQ (index abuse/rate guidance, 24 h block, sleep
  between calls): `https://commoncrawl.org/faq`
- Common Crawl status/perf guidance (503 backoff ≥10 s, <10 req/s
  small-request target): `https://status.commoncrawl.org/`
- Existing code: `src/engine/archive.rs` (`ArchiveClient`,
  `discover_js`, `fetch_snapshot`, `select_snapshots`,
  `canonicalize_original`), `src/engine/scan.rs` (`hunt_archive`).
