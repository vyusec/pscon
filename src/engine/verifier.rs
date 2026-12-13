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
    let hints = candidate.context_hints.as_str();
    let value = candidate.raw_value.as_str();

    if is_pii(rule) {
        return Classification {
            class: CLASS_PII.into(),
            reason: "Personal data pattern (validated: Luhn/mod-97/format)".into(),
            risk_factor: 1.0,
            live_checkable: false,
        };
    }

    if is_placeholder(value, hints) {
        // Still a candidate (kept for audit), but demoted hard.
        return Classification {
            class: CLASS_PLACEHOLDER.into(),
            reason: "Placeholder/example/test value or docs snippet".into(),
            risk_factor: 0.15,
            live_checkable: false,
        };
    }

    match rule {
        // --- Meant to be public in browser JS -------------------------------
        "firebase_url" => client_safe(
            "Firebase web config is designed for the browser; exposure risk \
             depends on Realtime DB/Firestore rules, not secrecy of the URL.",
        ),
        "google_api_key" => {
            if hints_contain(
                hints,
                &["maps", "firebase", "browser", "places", "youtube embed"],
            ) {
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
            live_checkable: false,
        },
        "telegram_bot_token" => Classification {
            class: CLASS_LIKELY_CREDENTIAL.into(),
            reason: "Telegram bot token: full bot control.".into(),
            risk_factor: 0.9,
            live_checkable: false,
        },
        "bearer_token" => {
            if hints_contain(hints, &["authorization", "bearer"])
                && candidate.rule_id == "bearer_token"
            {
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
            if hints_contain(hints, &["client_secret", "clientsecret", "oauth"]) {
                Classification {
                    class: CLASS_LIKELY_CREDENTIAL.into(),
                    reason: "OAuth client_secret assigned in client code; \
                             confidentiality expected — treat as exposed credential."
                        .into(),
                    risk_factor: 0.85,
                    live_checkable: false,
                }
            } else if hints_contain(hints, &["anon", "public", "publishable", "pk_live"]) {
                client_safe("Publishable/public key by naming/context; client-side by design.")
            } else if hints_contain(
                hints,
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

fn classify_jwt(value: &str) -> Classification {
    let jwt = decode_jwt(value);
    match jwt {
        Some(info) if info.alg_none => Classification {
            class: CLASS_JWT.into(),
            reason: "JWT with alg=none (unsigned) — not a credential; possible auth weakness."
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

fn is_placeholder(value: &str, hints: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    const PLACEHOLDER_MARKERS: &[&str] = &[
        "your-",
        "your_",
        "xxxx",
        "example",
        "placeholder",
        "changeme",
        "todo",
        "lorem",
        "dummy",
        "fake",
        "test-key",
        "test_key",
        "1234567890",
        "abcdefgh",
        "redacted",
        "<insert",
        "insert_here",
        "your-api-key",
        "your_api_key",
    ];
    if PLACEHOLDER_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    // Docs/example context strongly suggests a sample value.
    hints_contain(
        hints,
        &["example.com", "example.org", "docs.example", "// example"],
    ) && lower.contains("example")
}

#[derive(Debug)]
struct JwtInfo {
    alg_none: bool,
    expired: bool,
    service_role: bool,
    anon_role: bool,
}

fn decode_jwt(token: &str) -> Option<JwtInfo> {
    let mut parts = token.split('.');
    let header_b64 = parts.next()?;
    let payload_b64 = parts.next()?;
    let header = decode_b64url(header_b64)?;
    let payload = decode_b64url(payload_b64)?;
    let header_json: serde_json::Value = serde_json::from_slice(&header).ok()?;
    let payload_json: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    let alg_none = header_json
        .get("alg")
        .and_then(|v| v.as_str())
        .map(|a| a.eq_ignore_ascii_case("none"))
        .unwrap_or(false);
    let now = chrono::Utc::now().timestamp();
    let expired = payload_json
        .get("exp")
        .and_then(|v| v.as_i64())
        .map(|exp| exp < now)
        .unwrap_or(false);
    let role = payload_json
        .get("role")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let service_role = role.contains("service")
        || role.contains("admin")
        || payload_json.get("service_role").is_some();
    let anon_role = role.contains("anon")
        || role.contains("authenticated")
        || role.contains("public")
        || payload_json.get("anon").is_some();
    Some(JwtInfo {
        alg_none,
        expired,
        service_role,
        anon_role,
    })
}

fn decode_b64url(input: &str) -> Option<Vec<u8>> {
    let mut s = input.replace('-', "+").replace('_', "/");
    while !s.len().is_multiple_of(4) {
        s.push('=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(s.as_bytes())
        .ok()
}

/// Apply classification to a finding's risk/severity/is_real semantics.
pub fn adjusted_risk(base_risk: f32, classification: &Classification) -> f32 {
    (base_risk * classification.risk_factor).clamp(0.0, 1.0)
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
    let value = candidate.raw_value.trim();
    let verdict = match candidate.rule_id.as_str() {
        "github_pat" | "github_fine_grained" | "github_oauth" => {
            let resp = client
                .get("https://api.github.com/user")
                .header("Authorization", format!("Bearer {value}"))
                .header("User-Agent", "pscon-verifier")
                .send()
                .await
                .ok()?;
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            let login = extract_json_string(&body, "login");
            match status {
                200 => LiveVerdict::new(
                    "valid",
                    format!(
                        "GitHub token accepted (user: {})",
                        login.as_deref().unwrap_or("?")
                    ),
                ),
                401 => LiveVerdict::new("invalid", "GitHub token rejected (401)"),
                _ => LiveVerdict::new("unknown", format!("GitHub returned {status}")),
            }
        }
        "stripe_secret" | "stripe_restricted" => {
            let resp = client
                .get("https://api.stripe.com/v1/account")
                .basic_auth(value, None::<&str>)
                .send()
                .await
                .ok()?;
            let status = resp.status().as_u16();
            match status {
                200 => LiveVerdict::new("valid", "Stripe key accepted by live account check"),
                401 | 403 => LiveVerdict::new("invalid", "Stripe key rejected"),
                _ => LiveVerdict::new("unknown", format!("Stripe returned {status}")),
            }
        }
        "slack_token" => {
            let resp = client
                .post("https://slack.com/api/auth.test")
                .header("Authorization", format!("Bearer {value}"))
                .send()
                .await
                .ok()?;
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            let ok = body.contains("\"ok\":true") || body.contains("\"ok\": true");
            match (status, ok) {
                (200, true) => LiveVerdict::new("valid", "Slack auth.test succeeded"),
                (200, false) => LiveVerdict::new("invalid", "Slack auth.test failed"),
                _ => LiveVerdict::new("unknown", format!("Slack returned {status}")),
            }
        }
        "openai_key" => {
            let resp = client
                .get("https://api.openai.com/v1/models")
                .header("Authorization", format!("Bearer {value}"))
                .send()
                .await
                .ok()?;
            let status = resp.status().as_u16();
            match status {
                200 => LiveVerdict::new("valid", "OpenAI key accepted"),
                401 => LiveVerdict::new("invalid", "OpenAI key rejected (401)"),
                _ => LiveVerdict::new("unknown", format!("OpenAI returned {status}")),
            }
        }
        "sendgrid_key" => {
            let resp = client
                .get("https://api.sendgrid.com/v3/scopes")
                .header("Authorization", format!("Bearer {value}"))
                .send()
                .await
                .ok()?;
            let status = resp.status().as_u16();
            match status {
                200 => LiveVerdict::new("valid", "SendGrid key accepted"),
                401 | 403 => LiveVerdict::new("invalid", "SendGrid key rejected"),
                _ => LiveVerdict::new("unknown", format!("SendGrid returned {status}")),
            }
        }
        "discord_webhook" => {
            // Read-only: GET the webhook info endpoint (does not post).
            let resp = client.get(value).send().await.ok()?;
            let status = resp.status().as_u16();
            match status {
                200 => LiveVerdict::new("valid", "Discord webhook URL resolves"),
                404 => LiveVerdict::new("invalid", "Discord webhook not found (404)"),
                _ => LiveVerdict::new("unknown", format!("Discord returned {status}")),
            }
        }
        "aws_access_key" => LiveVerdict::new(
            "unknown",
            "AWS access key id alone cannot be validated without its secret; \
             offline classification only",
        ),
        _ => return None,
    };
    Some(verdict)
}

fn extract_json_string(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let idx = body.find(&needle)?;
    let rest = body[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

#[cfg(test)]
mod tests {
    // Test values are assembled at runtime: contiguous provider-shaped
    // literals trip secret scanners (incl. GitHub push protection).
    fn fake_stripe_key() -> String {
        format!("sk_live_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO")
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
        let c = classify(&cand(
            "stripe_secret",
            &fake_stripe_key(),
            "",
        ));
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
        let svc = format!(
            "{}.{}.sig",
            b64url(r#"{"alg":"HS256","typ":"JWT"}"#),
            b64url(r#"{"role":"service_role","exp":9999999999}"#)
        );
        let anon = format!(
            "{}.{}.sig",
            b64url(r#"{"alg":"HS256","typ":"JWT"}"#),
            b64url(r#"{"role":"anon","exp":9999999999}"#)
        );
        assert_eq!(
            classify(&cand("jwt", &svc, "")).class,
            CLASS_LIVE_CREDENTIAL
        );
        assert_eq!(classify(&cand("jwt", &anon, "")).class, CLASS_CLIENT_SAFE);
    }

    #[test]
    fn expired_jwt_demoted() {
        let tok = format!(
            "{}.{}.sig",
            b64url(r#"{"alg":"HS256"}"#),
            b64url(r#"{"role":"authenticated","exp":1000000000}"#)
        );
        let c = classify(&cand("jwt", &tok, ""));
        assert_eq!(c.class, CLASS_JWT);
        assert!(c.risk_factor < 0.5);
    }
}
