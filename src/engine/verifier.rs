//! Smart secret verification.
//!
//! Two stages:
//!
//! 1. **Offline classification** ([`classify`]) — runs always, at zero
//!    network cost. It separates values that are *meant* to be public in
//!    browser JS (Firebase web config, Google Maps browser keys, publishable
//!    Stripe keys, Supabase anon keys, Sentry DSNs, JWTs used as config)
//!    from credentials that grant privileged access (Stripe live secret
//!    keys, GitHub tokens, AWS secret keys, private keys, DB URLs…).
//!    JWTs are additionally decoded: `alg=none`, expired, or
//!    service-role-shaped payloads change the verdict.
//!
//! 2. **Live validation** ([`validate_live`]) — opt-in via
//!    `--verify-secrets`. Read-only provider identity endpoints only
//!    (GitHub `/user`, Stripe account, Slack `auth.test`, …). Never called
//!    for `client_safe` / `public_identifier` / `placeholder` classes, and
//!    never with PII. Results are `valid` / `invalid` / `unknown`.
//!
//! Verdict mapping is conservative: only a definitive provider rejection
//! (HTTP 401, Slack `ok:false` with an auth error code, a deleted Discord
//! webhook) yields `invalid`. Rate limits (429, GitHub 403 rate-limit
//! bodies, `Retry-After`), 5xx, timeouts and DNS/network failures all map
//! to `unknown` — a rate-limited credential must never be sunk as invalid.
//! The mapping itself is the pure [`verdict_for`] function, unit-tested
//! with a table-driven matrix (no network).
//!
//! Leak safety: verdict/classification text is built from static strings,
//! provider labels and numeric HTTP statuses only. Raw candidate values,
//! response bodies and transport-error text (which may embed the request
//! URL — for a Discord webhook the URL *is* the secret) are never
//! interpolated into details, reasons or logs. The single exception is a
//! sanitized GitHub login parsed from a 200 response.
//!
//! Risk adjustment: a validated-live secret gets boosted; a live-invalid
//! or offline-placeholder secret gets demoted so reports stay signal-dense.

use base64::Engine;
use serde::{Deserialize, Serialize};

use super::hunter::secrets::SecretCandidate;

pub const CLASS_CLIENT_SAFE: &str = "client_safe";
pub const CLASS_PUBLIC_ID: &str = "public_identifier";
pub const CLASS_LIVE_CREDENTIAL: &str = "live_credential";
pub const CLASS_LIKELY_CREDENTIAL: &str = "likely_credential";
pub const CLASS_SESSION_TOKEN: &str = "session_token";
pub const CLASS_JWT: &str = "jwt";
pub const CLASS_PII: &str = "pii";
pub const CLASS_PLACEHOLDER: &str = "placeholder";
pub const CLASS_UNKNOWN: &str = "unknown";

/// Cap on response-body bytes read during live validation. Provider
/// identity payloads are tiny; anything larger is an error page or a
/// hostile/broken endpoint and carries no verdict signal.
const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Classification {
    pub class: String,
    pub reason: String,
    /// Suggested risk multiplier applied on top of the rule/decision risk.
    pub risk_factor: f32,
    /// Whether this class is eligible for live validation.
    pub live_checkable: bool,
}

pub fn is_pii(rule_id: &str) -> bool {
    rule_id.starts_with("pii_")
}

/// Classify a candidate offline. `hints` is lower-cased surrounding text.
pub fn classify(candidate: &SecretCandidate) -> Classification {
    let rule = candidate.rule_id.as_str();
    let value = candidate.raw_value.as_str();
    // Hints are a ±60-char window that *includes the raw value itself*
    // (see hunter). Strip the value (case-insensitively) before hint
    // checks so a random key containing e.g. "maps" cannot self-promote
    // to client_safe, and a password value containing "password" cannot
    // self-trigger the generic branch.
    let hints = hints_excluding_value(candidate.context_hints.as_str(), value);

    if is_pii(rule) {
        return Classification {
            class: CLASS_PII.into(),
            reason: "Personal data pattern (validated: Luhn/mod-97/format)".into(),
            risk_factor: 1.0,
            live_checkable: false,
        };
    }

    // JWTs are high-entropy base64url; only strong placeholder markers
    // apply (a payload segment must never demote a service-role JWT just
    // because camel-splitting its base64 yields the token "test").
    let strong_only = matches!(rule, "jwt" | "supabase_anon_key");
    if is_placeholder(value, &hints, strong_only) {
        // Still a candidate (kept for audit), but demoted hard.
        return Classification {
            class: CLASS_PLACEHOLDER.into(),
            reason: "Placeholder/example/test value or docs snippet".into(),
            risk_factor: 0.15,
            live_checkable: false,
        };
    }

    // Publishable / test-mode keys are client-side by design regardless
    // of which rule surfaced them (no dedicated pk_* hunter rule exists).
    if let Some(c) = classify_value_prefix(value) {
        return c;
    }

    match rule {
        // --- Meant to be public in browser JS -------------------------------
        "firebase_url" => client_safe(
            "Firebase web config is designed for the browser; exposure risk \
             depends on Realtime DB/Firestore rules, not secrecy of the URL.",
        ),
        "google_api_key" => {
            // Only an actual Maps/Firebase/Places context (neighbouring
            // code, not the key bytes themselves) earns client_safe; a
            // bare "browser" mention is not enough.
            if hints_contain(&hints, &["maps", "firebase", "places"]) {
                client_safe(
                    "Google browser API key (Maps/Places/Firebase context); \
                     restrict by HTTP referrer + API scope in Google Cloud.",
                )
            } else {
                // Unknown scope: could be a server key. Still commonly shipped
                // in JS, so treat as public identifier, not a credential.
                Classification {
                    class: CLASS_PUBLIC_ID.into(),
                    reason: "Google API key: a public identifier when shipped in JS; \
                         risk depends on API restrictions (referrer/IP + API scope)."
                        .into(),
                    risk_factor: 0.45,
                    live_checkable: false,
                }
            }
        }
        "supabase_anon_key" | "jwt" => classify_jwt(value),
        "stripe_secret" | "stripe_restricted" => {
            live_credential("Stripe live secret/restricted key grants full API access.")
        }
        "aws_secret_key" | "aws_access_key" => {
            live_credential("AWS credential pair material (access key id / secret).")
        }
        "github_pat" | "github_fine_grained" | "github_oauth" | "gitlab_pat" => {
            live_credential("Source-control token with repo/API access.")
        }
        "openai_key" | "anthropic_key" => live_credential("AI provider API key (billing-bearing)."),
        "sendgrid_key" | "twilio_key" | "mailgun_key" => {
            live_credential("Messaging/email provider API key.")
        }
        "npm_token"
        | "heroku_key"
        | "supabase_service_key"
        | "square_token"
        | "paypal_token"
        | "azure_storage_key" => live_credential("Provider credential with account-level access."),
        "slack_token" => live_credential("Slack workspace token."),
        "database_url" => live_credential("Database connection string with embedded credentials."),
        "private_key" => live_credential("Private key material."),
        "discord_webhook" => Classification {
            class: CLASS_LIKELY_CREDENTIAL.into(),
            reason: "Discord webhook URL: posting capability; abuse/spam risk.".into(),
            risk_factor: 0.8,
            // Read-only GET on the webhook info endpoint is a safe check;
            // the URL path is the credential, so it is never logged.
            live_checkable: true,
        },
        "telegram_bot_token" => Classification {
            class: CLASS_LIKELY_CREDENTIAL.into(),
            reason: "Telegram bot token: full bot control.".into(),
            risk_factor: 0.9,
            live_checkable: false,
        },
        "bearer_token" => {
            if hints_contain(&hints, &["authorization", "bearer"]) {
                Classification {
                    class: CLASS_SESSION_TOKEN.into(),
                    reason: "Bearer/session token in code; likely short-lived or \
                             copied from a live session."
                        .into(),
                    risk_factor: 0.75,
                    live_checkable: false,
                }
            } else {
                likely("Bearer token literal.")
            }
        }
        "generic_secret_assignment" => {
            if hints_contain(&hints, &["client_secret", "clientsecret", "oauth"]) {
                Classification {
                    class: CLASS_LIKELY_CREDENTIAL.into(),
                    reason: "OAuth client_secret assigned in client code; \
                             confidentiality expected — treat as exposed credential."
                        .into(),
                    risk_factor: 0.85,
                    live_checkable: false,
                }
            } else if hints_contain(&hints, &["anon", "public", "publishable", "pk_live"]) {
                client_safe("Publishable/public key by naming/context; client-side by design.")
            } else if hints_contain(
                &hints,
                &[
                    "password",
                    "passwd",
                    "pwd",
                    "secret_key",
                    "private_key",
                    "db_pass",
                ],
            ) {
                live_credential("Password/private-key assignment in shipped code.")
            } else {
                likely("Generic high-entropy secret assignment; verify manually.")
            }
        }
        _ => likely("Unclassified credential-shaped value."),
    }
}

/// Lower-cased hints with the candidate's own raw value removed (the
/// hunter's ±60-char context window includes the value verbatim).
fn hints_excluding_value(hints: &str, value: &str) -> String {
    let lower_hints = hints.to_ascii_lowercase();
    let lower_value = value.trim().to_ascii_lowercase();
    if lower_value.is_empty() {
        return lower_hints;
    }
    lower_hints.replace(&lower_value, " ")
}

/// Publishable Stripe keys (`pk_live_`/`pk_test_`) are designed to ship in
/// browsers; test-mode secret keys (`sk_test_`/`rk_test_`) grant no live
/// access. Neither is ever live-checkable.
fn classify_value_prefix(value: &str) -> Option<Classification> {
    let lower = value.trim().to_ascii_lowercase();
    for prefix in ["pk_live_", "pk_test_"] {
        if lower.starts_with(prefix) {
            return Some(client_safe(
                "Stripe publishable key: designed for browser use; \
                 safety depends on server-side amount/product validation.",
            ));
        }
    }
    for prefix in ["sk_test_", "rk_test_"] {
        if lower.starts_with(prefix) {
            return Some(Classification {
                class: CLASS_PUBLIC_ID.into(),
                reason: "Stripe test-mode key: no access to live data.".into(),
                risk_factor: 0.3,
                live_checkable: false,
            });
        }
    }
    None
}

fn classify_jwt(value: &str) -> Classification {
    let jwt = decode_jwt_at(value, chrono::Utc::now().timestamp());
    match jwt {
        // Unsigned/malformed wins over every claim: role claims in an
        // unsigned token are attacker-controlled fiction.
        Some(info) if info.alg_none || info.alg_missing => Classification {
            class: CLASS_JWT.into(),
            reason: "JWT with alg=none or missing alg (unsigned/malformed) — \
                     not a credential; possible auth weakness."
                .into(),
            risk_factor: 0.5,
            live_checkable: false,
        },
        Some(info) if info.expired => Classification {
            class: CLASS_JWT.into(),
            reason: "Expired JWT — no longer usable as a credential.".into(),
            risk_factor: 0.25,
            live_checkable: false,
        },
        Some(info) if info.service_role => Classification {
            class: CLASS_LIVE_CREDENTIAL.into(),
            reason: "JWT payload carries a privileged role (e.g. Supabase \
                     service_role) — bypasses row-level security."
                .into(),
            risk_factor: 1.15,
            live_checkable: false,
        },
        Some(info) if info.anon_role => client_safe(
            "JWT payload is an anon/public role (e.g. Supabase anon key) — \
             designed for browser use; safety depends on RLS policies.",
        ),
        Some(info) if info.typ_confusion => Classification {
            class: CLASS_JWT.into(),
            reason: "JWT `typ` is not 'JWT' (possible token-type confusion); \
                     not classified as a service credential."
                .into(),
            risk_factor: 0.6,
            live_checkable: false,
        },
        Some(_) => Classification {
            class: CLASS_JWT.into(),
            reason: "Signed JWT in code; check `iss`/`aud`/`exp` and whether it \
                     is a long-lived service token."
                .into(),
            risk_factor: 0.8,
            live_checkable: false,
        },
        None => Classification {
            class: CLASS_JWT.into(),
            reason: "JWT-shaped value that failed to decode.".into(),
            risk_factor: 0.5,
            live_checkable: false,
        },
    }
}

fn client_safe(reason: &str) -> Classification {
    Classification {
        class: CLASS_CLIENT_SAFE.into(),
        reason: reason.into(),
        risk_factor: 0.2,
        live_checkable: false,
    }
}

fn live_credential(reason: &str) -> Classification {
    Classification {
        class: CLASS_LIVE_CREDENTIAL.into(),
        reason: reason.into(),
        risk_factor: 1.0,
        live_checkable: true,
    }
}

fn likely(reason: &str) -> Classification {
    Classification {
        class: CLASS_LIKELY_CREDENTIAL.into(),
        reason: reason.into(),
        risk_factor: 0.85,
        live_checkable: true,
    }
}

fn hints_contain(hints: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| hints.contains(n))
}

/// Provider key prefixes whose segments (`live`/`test`) must not be read
/// as placeholder markers during tokenization.
const KNOWN_VALUE_PREFIXES: &[&str] = &[
    "pk_live_", "pk_test_", "sk_live_", "sk_test_", "rk_live_", "rk_test_",
];

/// Split a value into lower-cased word tokens: boundaries at any
/// non-alphanumeric character and at lower→upper camel transitions.
/// Deliberately token-based (not substring) so that "test" inside
/// "latest"/"contest" and "fake" inside a random alnum run do not fire.
fn value_tokens(value: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut prev_lower_or_digit = false;
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower_or_digit && !cur.is_empty() {
                tokens.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            cur.push(ch);
            prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else {
            if !cur.is_empty() {
                tokens.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            prev_lower_or_digit = false;
        }
    }
    if !cur.is_empty() {
        tokens.push(cur.to_ascii_lowercase());
    }
    tokens
}

fn is_placeholder(value: &str, hints: &str, strong_only: bool) -> bool {
    let lower = value.to_ascii_lowercase();
    let body_lower: &str = KNOWN_VALUE_PREFIXES
        .iter()
        .find_map(|p| lower.strip_prefix(p))
        .unwrap_or(&lower);
    // Same suffix of the original-case value (prefixes are ASCII, and
    // to_ascii_lowercase preserves byte length) for camel tokenization.
    let body = &value[value.len() - body_lower.len()..];
    let joined: String = body_lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();

    // Strong markers: long/structured enough that appearing as a plain
    // substring of `joined` in a real high-entropy key is negligible
    // (e.g. the 7-char "example" in a 35+ char base62 key ≈ 10^-12).
    const STRONG_MARKERS: &[&str] = &[
        "yourapikey",
        "yourapi",
        "yourkey",
        "yourtoken",
        "apikeyhere",
        "insert",
        "placeholder",
        "changeme",
        "redacted",
        "example",
        "xxxx",
        "1234567890",
        "abcdefgh",
        "testkey",
        "test123",
        "loremipsum",
    ];
    if STRONG_MARKERS.iter().any(|m| joined.contains(m)) {
        return true;
    }
    if strong_only {
        return false;
    }

    let tokens = value_tokens(body);
    const TOKEN_MARKERS: &[&str] = &[
        "test",
        "example",
        "placeholder",
        "changeme",
        "dummy",
        "fake",
        "sample",
        "todo",
        "lorem",
        "redacted",
        "insert",
        "mock",
    ];
    if tokens.iter().any(|t| TOKEN_MARKERS.contains(&t.as_str())) {
        return true;
    }
    // "your-…-key/secret/token/here" templates in any delimiter style.
    for pair in tokens.windows(2) {
        if pair[0] == "your"
            && ["api", "key", "secret", "token", "here"].contains(&pair[1].as_str())
        {
            return true;
        }
    }
    if tokens.iter().any(|t| t == "your") && tokens.iter().any(|t| t == "here") {
        return true;
    }
    // Docs/example context strongly suggests a sample value.
    let docs_context = hints_contain(
        hints,
        &["example.com", "example.org", "docs.example", "// example"],
    );
    docs_context && tokens.iter().any(|t| t == "example" || t == "test")
}

#[derive(Debug)]
struct JwtInfo {
    alg_none: bool,
    alg_missing: bool,
    typ_confusion: bool,
    expired: bool,
    service_role: bool,
    anon_role: bool,
}

fn decode_jwt_at(token: &str, now: i64) -> Option<JwtInfo> {
    let token = token.trim();
    let parts: Vec<&str> = token.split('.').collect();
    // header.payload[.signature]; a missing/empty signature is allowed
    // here (alg=none tokens legitimately have one) — alg decides below.
    if parts.len() != 2 && parts.len() != 3 {
        return None;
    }
    if parts[0].is_empty() || parts[1].is_empty() {
        return None;
    }
    let header = decode_b64url(parts[0])?;
    let payload = decode_b64url(parts[1])?;
    let header_json: serde_json::Value = serde_json::from_slice(&header).ok()?;
    let payload_json: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    // Claims sets must be JSON objects; an array/string payload is not a JWT.
    header_json.as_object()?;
    payload_json.as_object()?;

    let alg = header_json.get("alg").and_then(|v| v.as_str());
    let alg_none = alg.map(|a| a.eq_ignore_ascii_case("none")).unwrap_or(false);
    let alg_missing = alg.is_none();
    let typ_confusion = header_json
        .get("typ")
        .and_then(|v| v.as_str())
        .map(|t| !t.eq_ignore_ascii_case("jwt"))
        .unwrap_or(false);
    let expired = payload_json
        .get("exp")
        .and_then(json_number_i64)
        .map(|exp| exp <= now)
        .unwrap_or(false);
    let roles = collect_jwt_roles(&payload_json);
    let service_role = roles.iter().any(|r| is_service_role(r));
    let anon_role = !service_role && roles.iter().any(|r| is_anon_role(r));
    Some(JwtInfo {
        alg_none,
        alg_missing,
        typ_confusion,
        expired,
        service_role,
        anon_role,
    })
}

fn json_number_i64(v: &serde_json::Value) -> Option<i64> {
    if let Some(i) = v.as_i64() {
        return Some(i);
    }
    let f = v.as_f64()?;
    if f.is_finite() && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
        Some(f as i64)
    } else {
        None
    }
}

/// Collect every role-shaped claim: top-level `role`, nested
/// `app_metadata`/`user_metadata` roles, a `roles` array, and boolean
/// `service_role`/`anon` flags. All lower-cased.
fn collect_jwt_roles(payload: &serde_json::Value) -> Vec<String> {
    fn push_value(out: &mut Vec<String>, v: Option<&serde_json::Value>) {
        match v {
            Some(serde_json::Value::String(s)) => {
                out.push(s.to_ascii_lowercase());
            }
            Some(serde_json::Value::Array(items)) => {
                for item in items.iter() {
                    // Clone-free path: collect directly from the item.
                    if let serde_json::Value::String(s) = item {
                        out.push(s.to_ascii_lowercase());
                    }
                }
            }
            _ => {}
        }
    }
    fn truthy(v: Option<&serde_json::Value>) -> bool {
        match v {
            Some(serde_json::Value::Bool(b)) => *b,
            Some(serde_json::Value::String(s)) => !s.trim().is_empty(),
            Some(serde_json::Value::Number(_)) => true,
            _ => false,
        }
    }
    let mut roles = Vec::new();
    push_value(&mut roles, payload.get("role"));
    push_value(
        &mut roles,
        payload.get("app_metadata").and_then(|m| m.get("role")),
    );
    push_value(
        &mut roles,
        payload.get("user_metadata").and_then(|m| m.get("role")),
    );
    push_value(&mut roles, payload.get("roles"));
    if truthy(payload.get("service_role")) {
        roles.push("service_role".into());
    }
    if truthy(payload.get("anon")) {
        roles.push("anon".into());
    }
    roles
}

/// Delimited-token role check: "service_role" and "SERVICE" match,
/// "services" does not.
fn role_tokens(role: &str) -> impl Iterator<Item = &str> {
    role.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
}

fn is_service_role(role: &str) -> bool {
    role_tokens(role).any(|t| {
        matches!(
            t,
            "service" | "admin" | "administrator" | "superadmin" | "superuser" | "root"
        )
    })
}

fn is_anon_role(role: &str) -> bool {
    role_tokens(role).any(|t| matches!(t, "anon" | "anonymous" | "public" | "authenticated"))
}

fn decode_b64url(input: &str) -> Option<Vec<u8>> {
    if input.is_empty() || input.len() > 16_384 {
        return None;
    }
    if input.contains('=') {
        // Padding, when present, must be trailing and complete the
        // final 4-char block.
        let unpadded = input.trim_end_matches('=');
        if unpadded.contains('=') || !input.len().is_multiple_of(4) {
            return None;
        }
    }
    let mut s = input.replace('-', "+").replace('_', "/");
    // Unpadded base64url: length mod 4 == 1 can never be valid encoding.
    match s.len() % 4 {
        0 => {}
        2 => s.push_str("=="),
        3 => s.push('='),
        _ => return None,
    }
    base64::engine::general_purpose::STANDARD
        .decode(s.as_bytes())
        .ok()
}

/// Apply classification to a finding's risk/severity/is_real semantics.
pub fn adjusted_risk(base_risk: f32, classification: &Classification) -> f32 {
    let adjusted = base_risk * classification.risk_factor;
    if adjusted.is_finite() {
        adjusted.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveVerdict {
    pub status: String, // valid | invalid | unknown
    pub detail: String,
}

impl LiveVerdict {
    fn new(status: &str, detail: impl Into<String>) -> Self {
        Self {
            status: status.into(),
            detail: detail.into(),
        }
    }
}

/// Providers with a safe, read-only identity endpoint. `Aws` exists only
/// so an access-key-id gets an explicit "cannot validate" verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Provider {
    GitHub,
    Stripe,
    Slack,
    OpenAI,
    SendGrid,
    Discord,
    Aws,
}

impl Provider {
    fn from_rule(rule: &str) -> Option<Self> {
        match rule {
            "github_pat" | "github_fine_grained" | "github_oauth" => Some(Self::GitHub),
            "stripe_secret" | "stripe_restricted" => Some(Self::Stripe),
            "slack_token" => Some(Self::Slack),
            "openai_key" => Some(Self::OpenAI),
            "sendgrid_key" => Some(Self::SendGrid),
            "discord_webhook" => Some(Self::Discord),
            "aws_access_key" => Some(Self::Aws),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::GitHub => "GitHub",
            Self::Stripe => "Stripe",
            Self::Slack => "Slack",
            Self::OpenAI => "OpenAI",
            Self::SendGrid => "SendGrid",
            Self::Discord => "Discord",
            Self::Aws => "AWS",
        }
    }
}

/// Pure HTTP → verdict mapping. `body` is a capped snippet used only for
/// structured signals (GitHub rate-limit text, Slack `ok`/`error`); it is
/// never copied into the detail string. `rate_limited` is derived from
/// `Retry-After` / `X-RateLimit-Remaining: 0` headers by the caller.
fn verdict_for(provider: Provider, status: u16, body: &str, rate_limited: bool) -> LiveVerdict {
    let label = provider.label();
    // A rate-limit signal overrides any 403/429 reading for every
    // provider: the credential was never actually evaluated.
    if rate_limited && (status == 403 || status == 429) {
        return LiveVerdict::new(
            "unknown",
            format!("{label} rate-limited ({status}); verdict deferred"),
        );
    }
    match provider {
        Provider::GitHub => match status {
            200 => LiveVerdict::new("valid", "GitHub token accepted"),
            // GitHub returns 401 ("Bad credentials") for a rejected token.
            401 => LiveVerdict::new("invalid", "GitHub token rejected (401)"),
            // 403 is ambiguous: primary/secondary rate limit, abuse
            // detection, SSO enforcement, or insufficient scope. None of
            // those prove the token invalid (bad tokens get 401).
            403 => {
                let lower = body.to_ascii_lowercase();
                if lower.contains("rate limit") || lower.contains("abuse detection") {
                    LiveVerdict::new("unknown", "GitHub rate-limited (403); verdict deferred")
                } else {
                    LiveVerdict::new(
                        "unknown",
                        "GitHub forbidden (403): scope/rate-limit ambiguity; \
                         cannot conclude invalid",
                    )
                }
            }
            429 => LiveVerdict::new("unknown", "GitHub rate-limited (429); verdict deferred"),
            _ => LiveVerdict::new(
                "unknown",
                format!("GitHub returned {status}; verdict deferred"),
            ),
        },
        Provider::Stripe => match status {
            200 => LiveVerdict::new("valid", "Stripe key accepted by live account check"),
            401 => LiveVerdict::new("invalid", "Stripe key rejected (401)"),
            // A restricted key (`rk_live_…`) can be perfectly valid yet
            // lack permission for /v1/account → 403. Only 401 ("Invalid
            // API Key provided") proves rejection.
            403 => LiveVerdict::new(
                "unknown",
                "Stripe returned 403: restricted/insufficient permission for \
                 this endpoint; cannot conclude invalid",
            ),
            429 => LiveVerdict::new("unknown", "Stripe rate-limited (429); verdict deferred"),
            _ => LiveVerdict::new(
                "unknown",
                format!("Stripe returned {status}; verdict deferred"),
            ),
        },
        Provider::Slack => {
            if status != 200 {
                // Slack auth.test answers 200 + ok:false for bad tokens;
                // anything non-200 here is transport/proxy/WAF noise.
                return LiveVerdict::new(
                    "unknown",
                    format!("Slack returned {status}; verdict deferred"),
                );
            }
            match parse_slack_auth_test(body) {
                Some(SlackVerdict::Ok) => LiveVerdict::new("valid", "Slack auth.test succeeded"),
                Some(SlackVerdict::AuthError(code)) => LiveVerdict::new(
                    "invalid",
                    format!("Slack auth.test rejected token ({code})"),
                ),
                Some(SlackVerdict::OtherError(code)) => LiveVerdict::new(
                    "unknown",
                    format!("Slack auth.test error ({code}); verdict deferred"),
                ),
                None => LiveVerdict::new(
                    "unknown",
                    "Slack returned non-JSON response; verdict deferred",
                ),
            }
        }
        Provider::OpenAI => match status {
            200 => LiveVerdict::new("valid", "OpenAI key accepted"),
            401 => LiveVerdict::new("invalid", "OpenAI key rejected (401)"),
            // 403 covers region blocks / project restrictions, not just
            // bad keys (bad keys get 401).
            403 => LiveVerdict::new(
                "unknown",
                "OpenAI forbidden (403): permission/region ambiguity; \
                 cannot conclude invalid",
            ),
            429 => LiveVerdict::new("unknown", "OpenAI rate-limited (429); verdict deferred"),
            _ => LiveVerdict::new(
                "unknown",
                format!("OpenAI returned {status}; verdict deferred"),
            ),
        },
        Provider::SendGrid => match status {
            200 => LiveVerdict::new("valid", "SendGrid key accepted"),
            401 => LiveVerdict::new("invalid", "SendGrid key rejected (401)"),
            // 403 on /scopes means insufficient key scopes, which says
            // nothing about whether the key exists.
            403 => LiveVerdict::new(
                "unknown",
                "SendGrid forbidden (403): insufficient scopes; \
                 cannot conclude invalid",
            ),
            429 => LiveVerdict::new("unknown", "SendGrid rate-limited (429); verdict deferred"),
            _ => LiveVerdict::new(
                "unknown",
                format!("SendGrid returned {status}; verdict deferred"),
            ),
        },
        Provider::Discord => match status {
            200 => LiveVerdict::new("valid", "Discord webhook URL resolves"),
            // GET on a deleted webhook returns 404 — definitive.
            404 => LiveVerdict::new("invalid", "Discord webhook not found (404)"),
            429 => LiveVerdict::new("unknown", "Discord rate-limited (429); verdict deferred"),
            _ => LiveVerdict::new(
                "unknown",
                format!("Discord returned {status}; verdict deferred"),
            ),
        },
        Provider::Aws => LiveVerdict::new(
            "unknown",
            "AWS access key id alone cannot be validated without its secret; \
             offline classification only",
        ),
    }
}

enum SlackVerdict {
    Ok,
    AuthError(String),
    OtherError(String),
}

/// Parse a Slack `auth.test` body. Returns `None` for non-JSON (HTML
/// error/WAF pages) so the caller can defer rather than guess.
fn parse_slack_auth_test(body: &str) -> Option<SlackVerdict> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    match value.get("ok").and_then(|v| v.as_bool()) {
        Some(true) => Some(SlackVerdict::Ok),
        Some(false) => {
            let code = value
                .get("error")
                .and_then(|v| v.as_str())
                .map(sanitize_error_code)
                .unwrap_or_default();
            // Only definitive auth failures prove the token invalid;
            // `rate_limited` and friends must defer.
            if matches!(
                code.as_str(),
                "invalid_token"
                    | "token_revoked"
                    | "account_inactive"
                    | "invalid_auth"
                    | "token_expired"
            ) {
                Some(SlackVerdict::AuthError(code))
            } else {
                Some(SlackVerdict::OtherError(if code.is_empty() {
                    "unknown_error".into()
                } else {
                    code
                }))
            }
        }
        None => None,
    }
}

/// Error codes are interpolated into a detail string, so reduce them to
/// a bounded `[a-z0-9_]` alphabet first.
fn sanitize_error_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(48)
        .collect::<String>()
        .to_ascii_lowercase()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportKind {
    Timeout,
    Connect,
    Body,
    Other,
}

fn transport_kind(err: &reqwest::Error) -> TransportKind {
    if err.is_timeout() {
        TransportKind::Timeout
    } else if err.is_connect() {
        // DNS failures, refused connections and TLS errors all land here.
        TransportKind::Connect
    } else if err.is_body() || err.is_decode() {
        TransportKind::Body
    } else {
        TransportKind::Other
    }
}

/// Transport failures are always `unknown` with a static detail — the
/// reqwest error text itself is never surfaced (it can embed the request
/// URL, which for Discord webhooks is the secret).
fn verdict_for_transport(provider: Provider, kind: TransportKind) -> LiveVerdict {
    let label = provider.label();
    let detail = match kind {
        TransportKind::Timeout => {
            format!("{label} request timed out; verdict deferred")
        }
        TransportKind::Connect => {
            format!("{label} network error (DNS/connect/TLS); verdict deferred")
        }
        TransportKind::Body => {
            format!("{label} response read error; verdict deferred")
        }
        TransportKind::Other => {
            format!("{label} request failed; verdict deferred")
        }
    };
    LiveVerdict::new("unknown", detail)
}

fn rate_limited_hint(headers: &reqwest::header::HeaderMap) -> bool {
    headers.get("retry-after").is_some()
        || headers
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim() == "0")
            .unwrap_or(false)
}

/// Read a response body up to `cap` bytes (streaming), lossy-decoded.
/// Tolerates truncated/invalid UTF-8 and mid-body read errors (returns
/// what was read); unparseable bodies map to `unknown` downstream.
async fn read_capped(mut resp: reqwest::Response, cap: usize) -> String {
    let mut buf: Vec<u8> = Vec::new();
    while buf.len() < cap {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remain = cap - buf.len();
                if chunk.len() > remain {
                    buf.extend_from_slice(&chunk[..remain]);
                    break;
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Extract a string field from a JSON body without substring slicing
/// (no byte-index panics on unicode, no escaped-quote confusion).
fn json_string_field(body: &str, key: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    value.get(key)?.as_str().map(str::to_string)
}

/// Reduce a provider-returned login to a log-safe token: GitHub logins
/// are `[A-Za-z0-9-]`, but anything else (controls, quotes, markup,
/// overlong strings) is dropped rather than risk log forging.
fn sanitize_login(login: &str) -> Option<String> {
    let cleaned: String = login
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Validate/normalize a Discord webhook URL before using it as a request
/// target: https only, Discord host only, no userinfo, and query/fragment
/// stripped (a `?token=`-style suffix must never be sent anywhere or
/// echoed). The path itself is the credential — it is used solely as the
/// GET target and never formatted into errors or details.
fn discord_webhook_endpoint(value: &str) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(value.trim()).ok()?;
    if url.scheme() != "https" {
        return None;
    }
    let host = url.host_str()?;
    let is_discord = host == "discord.com"
        || host.ends_with(".discord.com")
        || host == "discordapp.com"
        || host.ends_with(".discordapp.com");
    if !is_discord || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let mut clean = url;
    clean.set_query(None);
    clean.set_fragment(None);
    Some(clean)
}

/// Opt-in live validation. Read-only identity checks only; never sends
/// PII, never mutates provider state. Returns `None` when the class is not
/// eligible or no safe check exists.
pub async fn validate_live(candidate: &SecretCandidate) -> Option<LiveVerdict> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .ok()?;
    validate_live_with(&client, candidate).await
}

pub async fn validate_live_with(
    client: &reqwest::Client,
    candidate: &SecretCandidate,
) -> Option<LiveVerdict> {
    // Hard gate: classification is recomputed here (not trusted from the
    // caller) so client_safe / public_identifier / pii / placeholder
    // candidates can never reach the network through this entry point.
    if !classify(candidate).live_checkable {
        return None;
    }
    let value = candidate.raw_value.trim();
    if value.is_empty() {
        return None;
    }
    let provider = Provider::from_rule(&candidate.rule_id)?;

    // Secrets travel in Authorization headers (or, for Discord, in the
    // webhook path by design) — never in query strings.
    let request = match provider {
        Provider::GitHub => client
            .get("https://api.github.com/user")
            .header("Authorization", format!("Bearer {value}"))
            .header("User-Agent", "pscon-verifier"),
        Provider::Stripe => client
            .get("https://api.stripe.com/v1/account")
            .basic_auth(value, None::<&str>),
        Provider::Slack => client
            .post("https://slack.com/api/auth.test")
            .header("Authorization", format!("Bearer {value}")),
        Provider::OpenAI => client
            .get("https://api.openai.com/v1/models")
            .header("Authorization", format!("Bearer {value}")),
        Provider::SendGrid => client
            .get("https://api.sendgrid.com/v3/scopes")
            .header("Authorization", format!("Bearer {value}")),
        Provider::Discord => {
            let Some(endpoint) = discord_webhook_endpoint(value) else {
                return Some(LiveVerdict::new(
                    "unknown",
                    "Discord webhook URL malformed; verdict deferred",
                ));
            };
            client.get(endpoint)
        }
        Provider::Aws => {
            return Some(verdict_for(Provider::Aws, 0, "", false));
        }
    };

    let resp = match request.send().await {
        Ok(resp) => resp,
        Err(err) => {
            return Some(verdict_for_transport(provider, transport_kind(&err)));
        }
    };
    let status = resp.status().as_u16();
    let rate_limited = rate_limited_hint(resp.headers());
    let body = read_capped(resp, MAX_BODY_BYTES).await;
    let mut verdict = verdict_for(provider, status, &body, rate_limited);
    if provider == Provider::GitHub
        && verdict.status == "valid"
        && let Some(login) = json_string_field(&body, "login").and_then(|l| sanitize_login(&l))
    {
        verdict.detail = format!("GitHub token accepted (user: {login})");
    }
    Some(verdict)
}

#[cfg(test)]
mod tests {
    // Test values are assembled at runtime: contiguous provider-shaped
    // literals trip secret scanners (incl. GitHub push protection).
    fn fake_stripe_key() -> String {
        format!("sk_live_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO")
    }

    fn fake_github_token() -> String {
        format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1L2M3N4O5P6Q7R8")
    }

    fn fake_openai_key() -> String {
        format!("sk-{}", "projA1b2C3d4E5f6G7h8I9j0K1L2M3N4O5P6")
    }

    fn fake_pk_live() -> String {
        format!("pk_live_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO2")
    }

    fn fake_sk_test() -> String {
        format!("sk_test_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO3")
    }

    fn fake_discord_webhook() -> String {
        format!(
            "https://{host}.com/api/webhooks/{id}/{tok}",
            host = "discord",
            id = "112233445566778899",
            tok = "A1b2C3d4E5f6G7h8I9j0K1L2M3N4O5P6Q7R8sT9uV0"
        )
    }

    use super::*;
    use crate::engine::hunter::secrets::SecretCandidate;

    fn cand(rule: &str, raw: &str, hints: &str) -> SecretCandidate {
        SecretCandidate {
            line: 1,
            column: 1,
            rule_id: rule.into(),
            provider: "test".into(),
            description: "t".into(),
            severity: "high".into(),
            masked_value: "****".into(),
            entropy: 4.0,
            context: String::new(),
            raw_value: raw.into(),
            context_hints: hints.into(),
        }
    }

    fn b64url(s: &str) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s.as_bytes())
    }

    fn jwt_with(header_json: &str, payload_json: &str) -> String {
        format!("{}.{}.sig", b64url(header_json), b64url(payload_json))
    }

    #[test]
    fn firebase_is_client_safe() {
        let c = classify(&cand(
            "firebase_url",
            "https://demo-123.firebaseio.com",
            "firebase config",
        ));
        assert_eq!(c.class, CLASS_CLIENT_SAFE);
        assert!(!c.live_checkable);
    }

    #[test]
    fn stripe_live_is_credential() {
        let c = classify(&cand("stripe_secret", &fake_stripe_key(), ""));
        assert_eq!(c.class, CLASS_LIVE_CREDENTIAL);
        assert!(c.live_checkable);
    }

    #[test]
    fn placeholder_demoted() {
        let c = classify(&cand(
            "generic_secret_assignment",
            "your-api-key-here-1234",
            "",
        ));
        assert_eq!(c.class, CLASS_PLACEHOLDER);
    }

    #[test]
    fn supabase_service_vs_anon() {
        let svc = jwt_with(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"role":"service_role","exp":9999999999}"#,
        );
        let anon = jwt_with(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"role":"anon","exp":9999999999}"#,
        );
        assert_eq!(
            classify(&cand("jwt", &svc, "")).class,
            CLASS_LIVE_CREDENTIAL
        );
        assert_eq!(classify(&cand("jwt", &anon, "")).class, CLASS_CLIENT_SAFE);
    }

    #[test]
    fn expired_jwt_demoted() {
        let tok = jwt_with(
            r#"{"alg":"HS256"}"#,
            r#"{"role":"authenticated","exp":1000000000}"#,
        );
        let c = classify(&cand("jwt", &tok, ""));
        assert_eq!(c.class, CLASS_JWT);
        assert!(c.risk_factor < 0.5);
    }

    // --- Pure verdict mapping: table-driven, no network ---------------------

    /// Every row also carries a sentinel that must never appear in the
    /// detail (bodies/errors must not echo secrets back).
    const SENTINEL: &str = "SENTINEL-SECRET-DO-NOT-PRINT";

    fn assert_verdict(
        provider: Provider,
        status: u16,
        body: &str,
        rate_limited: bool,
        expected: &str,
    ) {
        let v = verdict_for(provider, status, body, rate_limited);
        assert_eq!(
            v.status, expected,
            "{provider:?} status={status} body={body:.40} rl={rate_limited}"
        );
        assert!(
            !v.detail.contains(SENTINEL),
            "detail leaked body content: {}",
            v.detail
        );
    }

    #[test]
    fn verdict_matrix_github() {
        use Provider::GitHub;
        let cases: &[(u16, &str, bool, &str)] = &[
            (200, "{}", false, "valid"),
            (200, r#"{"login":"octocat"}"#, false, "valid"),
            (401, r#"{"message":"Bad credentials"}"#, false, "invalid"),
            // 403 must never be invalid: rate limit / scope / SSO ambiguity.
            (403, "API rate limit exceeded", false, "unknown"),
            (
                403,
                "You have exceeded a secondary rate limit",
                false,
                "unknown",
            ),
            (403, "Forbidden", true, "unknown"),
            (403, "Forbidden", false, "unknown"),
            (429, "too many requests", false, "unknown"),
            (429, "", true, "unknown"),
            (500, "Internal Server Error", false, "unknown"),
            (
                502,
                "<html><title>cloudflare</title></html>",
                false,
                "unknown",
            ),
            (503, "", false, "unknown"),
            (404, "Not Found", false, "unknown"),
            (400, "Bad Request", false, "unknown"),
        ];
        for (status, body, rl, expected) in cases {
            assert_verdict(GitHub, *status, body, *rl, expected);
        }
        // Sentinel in a 401 body still yields a static detail.
        assert_verdict(GitHub, 401, SENTINEL, false, "invalid");
        assert_verdict(GitHub, 403, SENTINEL, false, "unknown");
    }

    #[test]
    fn verdict_matrix_stripe() {
        use Provider::Stripe;
        let cases: &[(u16, &str, bool, &str)] = &[
            (200, r#"{"id":"acct_123"}"#, false, "valid"),
            (
                401,
                r#"{"error":{"code":"api_key_invalid"}}"#,
                false,
                "invalid",
            ),
            // Restricted keys can be valid yet 403 on /v1/account.
            (403, r#"{"error":{"code":"forbidden"}}"#, false, "unknown"),
            (403, SENTINEL, true, "unknown"),
            (429, "", false, "unknown"),
            (500, "", false, "unknown"),
            (502, "<html>bad gateway</html>", false, "unknown"),
            (400, "", false, "unknown"),
            (404, "", false, "unknown"),
        ];
        for (status, body, rl, expected) in cases {
            assert_verdict(Stripe, *status, body, *rl, expected);
        }
    }

    #[test]
    fn verdict_matrix_slack() {
        use Provider::Slack;
        let cases: &[(u16, &str, bool, &str)] = &[
            (200, r#"{"ok":true,"team":"x"}"#, false, "valid"),
            (200, r#"{"ok": true}"#, false, "valid"),
            // Slack signals bad tokens with HTTP 200 + ok:false.
            (
                200,
                r#"{"ok":false,"error":"invalid_token"}"#,
                false,
                "invalid",
            ),
            (
                200,
                r#"{"ok":false,"error":"token_revoked"}"#,
                false,
                "invalid",
            ),
            (
                200,
                r#"{"ok":false,"error":"account_inactive"}"#,
                false,
                "invalid",
            ),
            // Non-auth errors must defer, never invalidate.
            (
                200,
                r#"{"ok":false,"error":"rate_limited"}"#,
                false,
                "unknown",
            ),
            (
                200,
                r#"{"ok":false,"error":"internal_error"}"#,
                false,
                "unknown",
            ),
            (200, r#"{"ok":false}"#, false, "unknown"),
            (
                200,
                "<html>Attention Required! | Cloudflare</html>",
                false,
                "unknown",
            ),
            (200, "", false, "unknown"),
            (429, "", false, "unknown"),
            (500, "", false, "unknown"),
            (
                401,
                r#"{"ok":false,"error":"invalid_token"}"#,
                false,
                "unknown",
            ),
            (403, "<html>forbidden</html>", false, "unknown"),
        ];
        for (status, body, rl, expected) in cases {
            assert_verdict(Slack, *status, body, *rl, expected);
        }
        // A hostile error code is sanitized to [a-z0-9_] before display.
        let v = verdict_for(
            Slack,
            200,
            "{\"ok\":false,\"error\":\"x\\\"; DROP\\n--\"}",
            false,
        );
        assert_eq!(v.status, "unknown");
        assert!(!v.detail.contains('"'));
        assert!(!v.detail.contains('\n'));
    }

    #[test]
    fn verdict_matrix_openai_sendgrid_discord() {
        use Provider::{Discord, OpenAI, SendGrid};
        let openai: &[(u16, &str, &str)] = &[
            (200, "{}", "valid"),
            (401, "Incorrect API key provided", "invalid"),
            (403, "forbidden", "unknown"),
            (429, "", "unknown"),
            (500, "", "unknown"),
            (503, "<html>challenge</html>", "unknown"),
        ];
        for (status, body, expected) in openai {
            assert_verdict(OpenAI, *status, body, false, expected);
        }
        let sendgrid: &[(u16, &str, &str)] = &[
            (200, "{}", "valid"),
            (401, "", "invalid"),
            // Insufficient scopes ≠ invalid key.
            (403, r#"[{"message":"forbidden"}]"#, "unknown"),
            (429, "", "unknown"),
            (500, "", "unknown"),
        ];
        for (status, body, expected) in sendgrid {
            assert_verdict(SendGrid, *status, body, false, expected);
        }
        let discord: &[(u16, &str, &str)] = &[
            (200, r#"{"id":"123"}"#, "valid"),
            // Deleted webhook: definitive invalid.
            (404, r#"{"message":"Unknown Webhook"}"#, "invalid"),
            (401, "", "unknown"),
            (403, "<html>cloudflare</html>", "unknown"),
            (429, "", "unknown"),
            (500, "", "unknown"),
        ];
        for (status, body, expected) in discord {
            assert_verdict(Discord, *status, body, false, expected);
        }
    }

    #[test]
    fn verdict_never_invalid_on_rate_limit_or_5xx() {
        // Sweep: for every provider, 429/5xx (with or without the header
        // hint) and transport failures are never "invalid".
        for provider in [
            Provider::GitHub,
            Provider::Stripe,
            Provider::Slack,
            Provider::OpenAI,
            Provider::SendGrid,
            Provider::Discord,
        ] {
            for status in [429u16, 500, 502, 503, 504] {
                for rl in [false, true] {
                    let v = verdict_for(provider, status, SENTINEL, rl);
                    assert_eq!(
                        v.status, "unknown",
                        "{provider:?} {status} rl={rl} must defer"
                    );
                    assert!(!v.detail.contains(SENTINEL));
                }
            }
            for kind in [
                TransportKind::Timeout,
                TransportKind::Connect,
                TransportKind::Body,
                TransportKind::Other,
            ] {
                let v = verdict_for_transport(provider, kind);
                assert_eq!(v.status, "unknown", "{provider:?} {kind:?} must defer");
            }
        }
    }

    #[test]
    fn verdict_for_tolerates_hostile_bodies() {
        // Non-JSON, unicode, control chars, oversized — no panics, no
        // invalid verdicts from body accidents.
        let huge = "a".repeat(200_000);
        let unicode = "héllo wörld \"quote\" \u{1} ßßß";
        for provider in [Provider::GitHub, Provider::Slack, Provider::Stripe] {
            for status in [200u16, 401, 403, 500] {
                let _ = verdict_for(provider, status, &huge, false);
                let _ = verdict_for(provider, status, unicode, false);
                let _ = verdict_for(provider, status, "", false);
            }
        }
        let v = verdict_for(Provider::Slack, 200, unicode, false);
        assert_eq!(v.status, "unknown");
    }

    #[test]
    fn github_login_extraction_is_sanitized() {
        let body = r#"{"login":"octo-cat_1"}"#;
        assert_eq!(
            json_string_field(body, "login").and_then(|l| sanitize_login(&l)),
            Some("octo-cat_1".to_string())
        );
        // Log-forging attempts (newline, quotes, markup) are stripped.
        let evil = "evil\n\"user<script>";
        let cleaned = sanitize_login(evil).unwrap_or_default();
        assert!(!cleaned.contains('\n') && !cleaned.contains('"') && !cleaned.contains('<'));
        assert_eq!(sanitize_login("\u{1}\u{2}"), None);
        assert_eq!(sanitize_login(""), None);
        // Malformed JSON / missing field: no panic, no value.
        assert_eq!(json_string_field("<html>nope</html>", "login"), None);
        assert_eq!(json_string_field(r#"{"x":1}"#, "login"), None);
        assert_eq!(json_string_field(r#"{"login":123}"#, "login"), None);
        // Unicode login doesn't panic and is trimmed to the safe set.
        let uni = json_string_field("{\"login\":\"héllo\"}", "login");
        let _ = uni.as_deref().map(sanitize_login);
    }

    #[test]
    fn discord_endpoint_sanitization() {
        let good = fake_discord_webhook();
        let url = discord_webhook_endpoint(&good).expect("valid webhook");
        assert_eq!(url.scheme(), "https");
        assert!(url.host_str().unwrap().ends_with("discord.com"));
        assert!(url.query().is_none());

        // Query/fragment carrying extra material is stripped, never sent.
        let with_query = format!("{good}?wait=true#frag");
        let cleaned = discord_webhook_endpoint(&with_query).expect("cleanable");
        assert!(cleaned.query().is_none());
        assert!(cleaned.fragment().is_none());
        assert!(!cleaned.to_string().contains("wait=true"));

        // Look-alike hosts, plain http, and userinfo tricks are rejected.
        let evil = format!(
            "https://{host}.com/api/webhooks/{id}/{tok}",
            host = "evil-discord-not",
            id = "123",
            tok = "abc"
        );
        assert!(discord_webhook_endpoint(&evil).is_none());
        let http_only = good.replacen("https://", "http://", 1);
        assert!(discord_webhook_endpoint(&http_only).is_none());
        let userinfo = format!(
            "https://user:pass@{good_host}",
            good_host = {
                let g = fake_discord_webhook();
                g.strip_prefix("https://").unwrap().to_string()
            }
        );
        assert!(discord_webhook_endpoint(&userinfo).is_none());
        assert!(discord_webhook_endpoint("not a url").is_none());
        assert!(discord_webhook_endpoint("").is_none());
    }

    // --- Classification edges -------------------------------------------------

    #[test]
    fn placeholder_markers_do_not_demote_real_keys() {
        // "test" inside ordinary English words ("latest", "contest").
        for value in [
            "latest-contest-value-987654321",
            "contest-winner-ticket-ab12cd34",
            "greatest-hits-playlist-2024x",
        ] {
            let c = classify(&cand("generic_secret_assignment", value, ""));
            assert_ne!(c.class, CLASS_PLACEHOLDER, "{value} wrongly placeholder");
        }
        // "fake" as a substring of one alnum token, not a delimited word.
        let c = classify(&cand(
            "generic_secret_assignment",
            "fakekeymaterial98765",
            "",
        ));
        assert_ne!(c.class, CLASS_PLACEHOLDER);
        // A Stripe-shaped key whose suffix contains "latest" innocently.
        let stripe = format!("sk_live_{}", "49latestX9mQ2vR8tY4wZ6pL3nB5r");
        let c = classify(&cand("stripe_secret", &stripe, ""));
        assert_eq!(c.class, CLASS_LIVE_CREDENTIAL);
        assert!(c.live_checkable);
        // Camel-case tokenization: "yourApiKey" style templates still fire
        // via the joined strong markers, mixed-case docs keys included.
        let c = classify(&cand(
            "generic_secret_assignment",
            "YourApiKeyGoesHere123456",
            "",
        ));
        assert_eq!(c.class, CLASS_PLACEHOLDER);
        // Delimited genuine markers still demote.
        for value in [
            "test-key-value-12345678",
            "my_example_secret_98765",
            "placeholder-value-abcdef12",
            "changeme-immediately-12345",
            "insert-your-real-key-here1",
        ] {
            let c = classify(&cand("generic_secret_assignment", value, ""));
            assert_eq!(c.class, CLASS_PLACEHOLDER, "{value} should be placeholder");
            assert!(!c.live_checkable);
        }
    }

    #[test]
    fn publishable_and_test_mode_keys() {
        let pk = fake_pk_live();
        for rule in ["generic_secret_assignment", "stripe_secret"] {
            let c = classify(&cand(rule, &pk, ""));
            assert_eq!(c.class, CLASS_CLIENT_SAFE, "pk_live via {rule}");
            assert!(!c.live_checkable);
        }
        let pk_test = format!("pk_test_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU");
        let c = classify(&cand("generic_secret_assignment", &pk_test, ""));
        assert_eq!(c.class, CLASS_CLIENT_SAFE);
        assert!(!c.live_checkable);

        let sk_test = fake_sk_test();
        let c = classify(&cand("generic_secret_assignment", &sk_test, ""));
        assert_eq!(c.class, CLASS_PUBLIC_ID);
        assert!(!c.live_checkable);
    }

    #[test]
    fn google_key_context_matrix() {
        let key = format!("AIza{}", "SyA1b2C3d4E5f6G7h8I9j0K1L2M3N4O5P");
        // Real Maps/Firebase context → client_safe.
        for hints in [
            "google maps javascript api key",
            "firebase config initializeapp",
            "places autocomplete widget",
            "new google.maps.marker",
        ] {
            let c = classify(&cand("google_api_key", &key, hints));
            assert_eq!(c.class, CLASS_CLIENT_SAFE, "hints: {hints}");
            assert!(!c.live_checkable);
        }
        // No Maps/Firebase context → public identifier only. A bare
        // "browser" mention no longer suffices.
        for hints in ["server side secret key", "browser key", "api key grant", ""] {
            let c = classify(&cand("google_api_key", &key, hints));
            assert_eq!(c.class, CLASS_PUBLIC_ID, "hints: {hints}");
            assert!(!c.live_checkable);
        }
        // The key bytes themselves must not self-promote: hints in the
        // real pipeline include the raw value, so simulate that with a
        // key whose bytes contain "maps".
        let self_promoting = format!("AIza{}", "x9MaPsQ2wE4rT6yU8iO1pA3sD5fG7");
        let hints_with_value = format!("apiKey: {self_promoting}");
        let c = classify(&cand("google_api_key", &self_promoting, &hints_with_value));
        assert_eq!(c.class, CLASS_PUBLIC_ID);
    }

    #[test]
    fn jwt_role_and_header_edges() {
        let hdr = r#"{"alg":"HS256","typ":"JWT"}"#;
        // service_role via roles array / nested metadata / case / admin.
        for payload in [
            r#"{"roles":["authenticated","service_role"],"exp":9999999999}"#,
            r#"{"app_metadata":{"role":"service_role"},"exp":9999999999}"#,
            r#"{"user_metadata":{"role":"SERVICE_ROLE"},"exp":9999999999}"#,
            r#"{"role":"administrator","exp":9999999999}"#,
            r#"{"service_role":true,"exp":9999999999}"#,
        ] {
            let tok = jwt_with(hdr, payload);
            let c = classify(&cand("jwt", &tok, ""));
            assert_eq!(c.class, CLASS_LIVE_CREDENTIAL, "payload: {payload}");
            assert!(!c.live_checkable);
        }
        // "services" is not the service role (delimited-token match).
        let tok = jwt_with(hdr, r#"{"role":"services","exp":9999999999}"#);
        assert_eq!(classify(&cand("jwt", &tok, "")).class, CLASS_JWT);
        // Nested anon role → client_safe.
        let tok = jwt_with(hdr, r#"{"user_metadata":{"role":"anon"},"exp":9999999999}"#);
        assert_eq!(classify(&cand("jwt", &tok, "")).class, CLASS_CLIENT_SAFE);
        // False flag does not count as service_role.
        let tok = jwt_with(
            hdr,
            r#"{"role":"anon","service_role":false,"exp":9999999999}"#,
        );
        assert_eq!(classify(&cand("jwt", &tok, "")).class, CLASS_CLIENT_SAFE);

        // alg=none beats a privileged role claim (unsigned = untrusted).
        let tok = jwt_with(
            r#"{"alg":"none","typ":"JWT"}"#,
            r#"{"role":"service_role","exp":9999999999}"#,
        );
        let c = classify(&cand("jwt", &tok, ""));
        assert_eq!(c.class, CLASS_JWT);
        assert!(!c.live_checkable);
        // Missing alg → same unsigned/malformed bucket.
        let tok = jwt_with(r#"{"typ":"JWT"}"#, r#"{"role":"anon","exp":9999999999}"#);
        let info = decode_jwt_at(&tok, 1_700_000_000).expect("decodes");
        assert!(info.alg_missing && !info.alg_none);
        assert_eq!(classify(&cand("jwt", &tok, "")).class, CLASS_JWT);

        // typ confusion: scoped to generic JWT, but a service_role claim
        // still wins precedence (see classify_jwt ordering).
        let tok = jwt_with(
            r#"{"alg":"HS256","typ":"at+jwt"}"#,
            r#"{"role":"user","exp":9999999999}"#,
        );
        let c = classify(&cand("jwt", &tok, ""));
        assert_eq!(c.class, CLASS_JWT);
        assert!((c.risk_factor - 0.6).abs() < 1e-6);
        let tok = jwt_with(
            r#"{"alg":"HS256","typ":"refresh"}"#,
            r#"{"role":"service_role","exp":9999999999}"#,
        );
        assert_eq!(
            classify(&cand("jwt", &tok, "")).class,
            CLASS_LIVE_CREDENTIAL
        );

        // Float exp parses; exp == now is expired (RFC 7519: reject on/after).
        let tok = jwt_with(hdr, r#"{"role":"anon","exp":9999999999.0}"#);
        let info = decode_jwt_at(&tok, 1_700_000_000).expect("decodes");
        assert!(!info.expired);
        let info = decode_jwt_at(&tok, 9_999_999_999).expect("decodes");
        assert!(info.expired);

        // Two-part token (no signature segment) still decodes.
        let two_part = format!(
            "{}.{}",
            b64url(hdr),
            b64url(r#"{"role":"anon","exp":9999999999}"#)
        );
        assert_eq!(
            classify(&cand("supabase_anon_key", &two_part, "")).class,
            CLASS_CLIENT_SAFE
        );
        // Four parts / array payload / empty segments do not decode.
        let four = format!("{}.{}.sig.extra", b64url(hdr), b64url(r#"{"role":"anon"}"#));
        assert!(decode_jwt_at(&four, 1_700_000_000).is_none());
        let arr = jwt_with(hdr, "[1,2,3]");
        assert!(decode_jwt_at(&arr, 1_700_000_000).is_none());
    }

    #[test]
    fn b64url_strictness() {
        assert_eq!(decode_b64url("YWI").as_deref(), Some(b"ab".as_slice()));
        assert_eq!(decode_b64url("YQ").as_deref(), Some(b"a".as_slice()));
        assert_eq!(decode_b64url("YQ==").as_deref(), Some(b"a".as_slice()));
        assert_eq!(decode_b64url("YWI="), Some(b"ab".to_vec()));
        // Length mod 4 == 1 is never valid unpadded base64url.
        assert!(decode_b64url("a").is_none());
        assert!(decode_b64url("abcde").is_none());
        // Misplaced padding / inner '=' rejected.
        assert!(decode_b64url("Y=Q=").is_none());
        assert!(decode_b64url("YQ=A").is_none());
        assert!(decode_b64url("").is_none());
        assert!(decode_b64url("!!!notb64!!!").is_none());
    }

    // --- live_checkable gate matrix ------------------------------------------

    #[test]
    fn live_checkable_gate_matrix() {
        let anon_jwt = jwt_with(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"role":"anon","exp":9999999999}"#,
        );
        let svc_jwt = jwt_with(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"role":"service_role","exp":9999999999}"#,
        );
        let google_key = format!("AIza{}", "SyA1b2C3d4E5f6G7h8I9j0K1L2M3N4O5P");
        let rows: Vec<(&str, String, &str, &str, bool)> = vec![
            // (rule, value, hints, expected class, expected checkable)
            (
                "firebase_url",
                "https://demo-123.firebaseio.com".into(),
                "firebase config",
                CLASS_CLIENT_SAFE,
                false,
            ),
            (
                "google_api_key",
                google_key.clone(),
                "google maps api",
                CLASS_CLIENT_SAFE,
                false,
            ),
            (
                "google_api_key",
                google_key.clone(),
                "server key",
                CLASS_PUBLIC_ID,
                false,
            ),
            ("google_api_key", google_key, "", CLASS_PUBLIC_ID, false),
            (
                "pii_email",
                format!("user@{}.com", "example"),
                "",
                CLASS_PII,
                false,
            ),
            (
                "pii_credit_card",
                "4111111111111111".into(),
                "",
                CLASS_PII,
                false,
            ),
            (
                "generic_secret_assignment",
                "your-api-key-here-1234".into(),
                "",
                CLASS_PLACEHOLDER,
                false,
            ),
            ("jwt", anon_jwt.clone(), "", CLASS_CLIENT_SAFE, false),
            ("supabase_anon_key", anon_jwt, "", CLASS_CLIENT_SAFE, false),
            (
                "generic_secret_assignment",
                fake_pk_live(),
                "",
                CLASS_CLIENT_SAFE,
                false,
            ),
            (
                "generic_secret_assignment",
                fake_sk_test(),
                "",
                CLASS_PUBLIC_ID,
                false,
            ),
            (
                "stripe_secret",
                fake_stripe_key(),
                "",
                CLASS_LIVE_CREDENTIAL,
                true,
            ),
            (
                "github_pat",
                fake_github_token(),
                "",
                CLASS_LIVE_CREDENTIAL,
                true,
            ),
            (
                "openai_key",
                fake_openai_key(),
                "",
                CLASS_LIVE_CREDENTIAL,
                true,
            ),
            (
                "discord_webhook",
                fake_discord_webhook(),
                "",
                CLASS_LIKELY_CREDENTIAL,
                true,
            ),
            (
                "telegram_bot_token",
                format!("123456789:{}", "A1b2C3d4E5f6G7h8I9j0K1L2M3N4O5"),
                "",
                CLASS_LIKELY_CREDENTIAL,
                false,
            ),
            (
                "bearer_token",
                "A1b2C3d4E5f6G7h8I9j0K1L2M3N4O5P6".into(),
                "authorization: bearer",
                CLASS_SESSION_TOKEN,
                false,
            ),
            ("jwt", svc_jwt, "", CLASS_LIVE_CREDENTIAL, false),
        ];
        for (rule, value, hints, expected_class, expected_checkable) in &rows {
            let c = classify(&cand(rule, value, hints));
            assert_eq!(
                &c.class, *expected_class,
                "rule={rule} value-prefix={:.8}",
                value
            );
            assert_eq!(
                c.live_checkable, *expected_checkable,
                "rule={rule} class={}",
                c.class
            );
            if matches!(
                c.class.as_str(),
                CLASS_CLIENT_SAFE | CLASS_PUBLIC_ID | CLASS_PII | CLASS_PLACEHOLDER
            ) {
                assert!(
                    !c.live_checkable,
                    "protected class {} must never be checkable (rule={rule})",
                    c.class
                );
            }
            // Reasons are static text: never echo the raw value.
            if value.len() > 8 {
                assert!(
                    !c.reason.contains(value.as_str()),
                    "reason leaked raw value for rule={rule}"
                );
            }
        }
    }

    #[tokio::test]
    async fn validate_live_never_transmits_uncheckable() {
        // The gate returns before any network I/O, so this runs offline:
        // checkable-rule candidates that classify as placeholder/client_safe
        // must be refused outright.
        let client = reqwest::Client::new();
        let placeholder_discord = format!(
            "https://{host}.com/api/webhooks/{id}/{tok}",
            host = "discord",
            id = "123456789012345678",
            tok = "example-token-value-123456"
        );
        let placeholder_stripe = format!("sk_live_{}", "exampleA1b2C3d4E5f6G7h8I9");
        for candidate in [
            cand("discord_webhook", &placeholder_discord, ""),
            cand("stripe_secret", &placeholder_stripe, ""),
            cand("pii_email", "user@example.com", ""),
            cand(
                "firebase_url",
                "https://demo-123.firebaseio.com",
                "firebase",
            ),
            cand("generic_secret_assignment", &fake_pk_live(), ""),
        ] {
            let verdict = validate_live_with(&client, &candidate).await;
            assert!(
                verdict.is_none(),
                "rule={} class={} must never be sent",
                candidate.rule_id,
                classify(&candidate).class
            );
        }
    }

    #[test]
    fn adjusted_risk_sanitizes_non_finite() {
        let c = classify(&cand("stripe_secret", &fake_stripe_key(), ""));
        assert_eq!(adjusted_risk(0.8, &c), 0.8);
        assert_eq!(adjusted_risk(f32::NAN, &c), 0.0);
        assert_eq!(adjusted_risk(f32::INFINITY, &c), 0.0);
        let p = classify(&cand(
            "generic_secret_assignment",
            "your-api-key-here-1234",
            "",
        ));
        assert!((adjusted_risk(0.8, &p) - 0.12).abs() < 1e-6);
    }
}
