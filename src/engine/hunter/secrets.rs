//! Hunting for secrets and PII in JavaScript (and other text assets).
//!
//! Two scanners live here:
//!
//! * `secrets::scan` — the original credential rules (known provider formats).
//! * `pii::scan` — personal-data rules (email, phone, card/Luhn, SSN, IBAN,
//!   private IP). PII values are masked the same way secrets are, but the
//!   `masked_value` keeps enough shape (email domain, last 4 digits) to be
//!   triageable without storing the raw value.
//!
//! Raw matched values are never returned outside this module except through
//! the in-memory candidate used for live verification during a scan. Stored
//! context is redacted so a report cannot leak the raw value.

use std::collections::HashMap;

use once_cell::sync::Lazy;
use regex::Regex;

#[derive(Debug, Clone)]
pub struct SecretCandidate {
    pub line: u32,
    pub column: u32,
    pub rule_id: String,
    pub provider: String,
    pub description: String,
    pub severity: String,
    pub masked_value: String,
    pub entropy: f32,
    pub context: String,
    /// Raw matched value. Kept in memory only for opt-in live verification;
    /// never persisted (storage keeps `masked_value` and redacted `context`).
    pub raw_value: String,
    /// Line-local context hints used by the smart classifier (lower-cased
    /// variable/key names around the match).
    pub context_hints: String,
}

struct SecretRule {
    id: &'static str,
    provider: &'static str,
    description: &'static str,
    severity: &'static str,
    regex: Regex,
    group: usize,
    require_entropy: bool,
}

static RULES: Lazy<Vec<SecretRule>> = Lazy::new(|| {
    let mut rules = Vec::new();
    let mut add = |id, provider, description, severity, pattern: &str, group, require_entropy| {
        if let Ok(regex) = Regex::new(pattern) {
            rules.push(SecretRule {
                id,
                provider,
                description,
                severity,
                regex,
                group,
                require_entropy,
            });
        }
    };

    add(
        "aws_access_key",
        "aws",
        "AWS access key ID",
        "high",
        r"\b(AKIA[0-9A-Z]{16})\b",
        1,
        false,
    );
    add(
        "aws_secret_key",
        "aws",
        "AWS secret access key",
        "critical",
        r#"(?i)aws_secret_access_key\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})"#,
        1,
        true,
    );
    add(
        "github_pat",
        "github",
        "GitHub personal access token",
        "critical",
        r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b",
        1,
        false,
    );
    add(
        "github_fine_grained",
        "github",
        "GitHub fine-grained token",
        "critical",
        r"\b(github_pat_[A-Za-z0-9_]{20,255})\b",
        1,
        false,
    );
    add(
        "github_oauth",
        "github",
        "GitHub OAuth token",
        "critical",
        r"\b(gho_[A-Za-z0-9]{36,255})\b",
        1,
        false,
    );
    add(
        "gitlab_pat",
        "gitlab",
        "GitLab personal access token",
        "critical",
        r"\b(glpat-[A-Za-z0-9_\-]{20,255})\b",
        1,
        false,
    );
    add(
        "slack_token",
        "slack",
        "Slack token",
        "high",
        r"\b(xox[baprs]-[A-Za-z0-9-]{10,255})\b",
        1,
        false,
    );
    add(
        "stripe_secret",
        "stripe",
        "Stripe secret key",
        "critical",
        r"\b((?:sk|rk)_live_[A-Za-z0-9]{16,255})\b",
        1,
        false,
    );
    add(
        "stripe_restricted",
        "stripe",
        "Stripe restricted key",
        "high",
        r"\b(rk_live_[A-Za-z0-9]{16,255})\b",
        1,
        false,
    );
    add(
        "google_api_key",
        "google",
        "Google API key",
        "high",
        r"\b(AIza[0-9A-Za-z_-]{35})\b",
        1,
        false,
    );
    add(
        "google_oauth_client_secret",
        "google",
        "Google OAuth client secret",
        "critical",
        r"\b(GOCSPX-[A-Za-z0-9_\-]{10,255})\b",
        1,
        false,
    );
    add(
        "firebase_url",
        "firebase",
        "Firebase database URL",
        "medium",
        r#"\b(https://[a-z0-9\-]+\.(?:firebaseio\.com|firebasedatabase\.app)(?:/[^\s"'<>]*)?)\b"#,
        1,
        false,
    );
    add(
        "openai_key",
        "openai",
        "OpenAI API key",
        "critical",
        r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{20,255})\b",
        1,
        false,
    );
    add(
        "anthropic_key",
        "anthropic",
        "Anthropic API key",
        "critical",
        r"\b(sk-ant-[A-Za-z0-9_\-]{20,255})\b",
        1,
        false,
    );
    add(
        "sendgrid_key",
        "sendgrid",
        "SendGrid API key",
        "high",
        r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b",
        1,
        false,
    );
    add(
        "twilio_key",
        "twilio",
        "Twilio API key",
        "high",
        r"\b(SK[0-9a-fA-F]{32})\b",
        1,
        false,
    );
    add(
        "npm_token",
        "npm",
        "npm access token",
        "high",
        r"\b(npm_[A-Za-z0-9]{36})\b",
        1,
        false,
    );
    add(
        "heroku_key",
        "heroku",
        "Heroku API key",
        "high",
        r"\b(heroku_[A-Za-z0-9]{32,})\b",
        1,
        false,
    );
    add(
        "supabase_service_key",
        "supabase",
        "Supabase service role key",
        "critical",
        r"\b(sbp_[A-Za-z0-9]{40,})\b",
        1,
        false,
    );
    add(
        "supabase_anon_key",
        "supabase",
        "Supabase anon key (JWT)",
        "medium",
        r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
        1,
        false,
    );
    add(
        "jwt",
        "generic",
        "JSON Web Token",
        "medium",
        r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
        1,
        false,
    );
    add(
        "private_key",
        "generic",
        "Private key block",
        "critical",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
        0,
        false,
    );
    add(
        "database_url",
        "generic",
        "Database connection string with credentials",
        "critical",
        r#"(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s"'<>]{8,})"#,
        1,
        true,
    );
    add(
        "bearer_token",
        "generic",
        "Bearer token",
        "medium",
        r#"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{20,}={0,2})"#,
        1,
        true,
    );
    add(
        "generic_secret_assignment",
        "generic",
        "High-entropy secret assignment",
        "medium",
        r#"(?i)(?:api[_-]?key|secret|token|password|passwd|authorization)\s*[:=]\s*['"]([A-Za-z0-9_\-./+=]{16,})['"]"#,
        1,
        true,
    );
    add(
        "discord_webhook",
        "discord",
        "Discord webhook URL",
        "high",
        r"(https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+)",
        1,
        false,
    );
    add(
        "telegram_bot_token",
        "telegram",
        "Telegram bot token",
        "high",
        r"\b([0-9]{8,10}:[A-Za-z0-9_\-]{35})\b",
        1,
        false,
    );
    add(
        "mailgun_key",
        "mailgun",
        "Mailgun API key",
        "high",
        r"\b(key-[0-9a-z]{32})\b",
        1,
        false,
    );
    add(
        "square_token",
        "square",
        "Square access token",
        "critical",
        r"\b(EAAA[A-Za-z0-9_\-]{20,255})\b",
        1,
        false,
    );
    add(
        "paypal_token",
        "paypal",
        "PayPal access token",
        "high",
        r"\b(access_token\$production\$[A-Za-z0-9_\-]{10,255}\$[A-Za-z0-9_\-]{10,255})\b",
        1,
        false,
    );
    add(
        "azure_storage_key",
        "azure",
        "Azure storage account key",
        "critical",
        r#"(?i)(?:accountkey|storage[_-]?key|azure[_-]?key)\s*[:=]\s*['"]?([A-Za-z0-9+/]{86}==)"#,
        1,
        true,
    );
    rules
});

pub fn scan(source: &str, _asset_url: &str) -> Vec<SecretCandidate> {
    let mut out = Vec::new();
    let mut seen: HashMap<(String, String), bool> = HashMap::new();
    for rule in RULES.iter() {
        for cap in rule.regex.captures_iter(source) {
            let Some(m) = cap.get(rule.group) else {
                continue;
            };
            let value = m.as_str();
            if value.len() < 8 {
                continue;
            }
            let entropy = shannon_entropy(value);
            if rule.require_entropy && entropy < 3.0 {
                continue;
            }
            let masked = mask(value);
            let key = (rule.id.to_string(), masked.clone());
            if seen.insert(key, true).is_some() {
                continue;
            }
            let line = source[..m.start()].bytes().filter(|b| *b == b'\n').count() as u32 + 1;
            let line_start = source[..m.start()].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let column = (m.start() - line_start) as u32 + 1;
            let ctx_start = m.start().saturating_sub(60);
            let ctx_end = (m.end() + 60).min(source.len());
            let raw_context = source
                .get(ctx_start..ctx_end)
                .unwrap_or_default()
                .replace('\n', " ")
                .trim()
                .to_string();
            // Redact the raw value from stored context so reports never leak it.
            let context = redact_context(&raw_context, value, &masked);
            out.push(SecretCandidate {
                line,
                column,
                rule_id: rule.id.to_string(),
                provider: rule.provider.to_string(),
                description: rule.description.to_string(),
                severity: rule.severity.to_string(),
                masked_value: masked,
                entropy,
                context,
                raw_value: value.to_string(),
                context_hints: context_hints(&raw_context),
            });
        }
    }
    // Drop the generic assignment rule when a specific provider rule
    // already matched the same raw value (avoids double-reporting, e.g.
    // a Google key matched both as `google_api_key` and as a generic
    // `apiKey:` assignment with conflicting classifications).
    let specific_values: std::collections::HashSet<String> = out
        .iter()
        .filter(|c| c.rule_id != "generic_secret_assignment")
        .map(|c| c.raw_value.clone())
        .collect();
    out.retain(|c| {
        c.rule_id != "generic_secret_assignment" || !specific_values.contains(c.raw_value.as_str())
    });
    out.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| b.entropy.total_cmp(&a.entropy))
    });
    out
}

/// Replace every occurrence of the raw secret (and its URL-safe/escaped
/// forms) in a context snippet with the masked form.
pub fn redact_context(context: &str, raw: &str, masked: &str) -> String {
    if raw.is_empty() || context.is_empty() {
        return context.to_string();
    }
    let mut out = context.replace(raw, masked);
    // JSON-escaped variants (\/, \uXXXX) rarely appear, but a plain
    // backslash-escaped quote form does in minified JS strings.
    let escaped = raw.replace('\\', "\\\\");
    if escaped != raw {
        out = out.replace(&escaped, masked);
    }
    // A neighbouring *different* secret can fall inside this snippet's
    // ±60-char window (e.g. Firebase config line right above a Stripe
    // key). Scrub any remaining secret/PII-shaped substrings.
    scrub_context(&out)
}

/// Scrub any secret/PII-shaped substrings from a context snippet,
/// replacing each with its masked form. Runs every hunter rule regex
/// over the snippet, so stored context can never contain a raw
/// credential or PII value — its own or a neighbour's.
pub fn scrub_context(context: &str) -> String {
    let mut out = context.to_string();
    for rule in RULES.iter() {
        let found: Vec<(usize, usize, usize)> = rule
            .regex
            .captures_iter(&out)
            .filter_map(|cap| {
                let m = cap.get(rule.group)?;
                if m.as_str().len() < 8 {
                    return None;
                }
                Some((m.start(), m.end(), rule.group))
            })
            .collect();
        // Replace back-to-front so offsets stay valid.
        for (start, end, _group) in found.into_iter().rev() {
            let raw = out[start..end].to_string();
            let masked = mask(&raw);
            out.replace_range(start..end, &masked);
        }
    }
    // PII shapes (emails/phones/cards/SSNs/IBANs/IPs) via the pii regexes.
    super::pii::scrub_pii_shapes(&mut out);
    out
}

/// Lower-cased hints from surrounding text used by the smart classifier:
/// variable names, object keys and nearby keywords.
pub fn context_hints(context: &str) -> String {
    context.to_ascii_lowercase()
}

pub fn shannon_entropy(value: &str) -> f32 {
    if value.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for byte in value.bytes() {
        counts[byte as usize] += 1;
    }
    let len = value.len() as f32;
    let mut entropy = 0.0;
    for count in counts {
        if count == 0 {
            continue;
        }
        let p = count as f32 / len;
        entropy -= p * p.log2();
    }
    entropy
}

pub fn mask(value: &str) -> String {
    if value.len() <= 8 {
        return "*".repeat(value.len());
    }
    let prefix: String = value.chars().take(4).collect();
    let suffix: String = value
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}…{suffix}")
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test values are assembled at runtime: contiguous provider-shaped
    // literals trip secret scanners (incl. GitHub push protection).
    fn fake_stripe_key() -> String {
        format!("sk_live_{}", "51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO")
    }

    fn fake_aws_key() -> String {
        format!("AKIA{}", "IOSFODNN7EXAMPLE")
    }

    fn fake_google_key() -> String {
        format!("AIza{}", "SyB8xK2mQ9vR4tY7wZ3pL6nB1rT5yU8iO0a")
    }

    use crate::engine::hunter;
    use crate::engine::verifier;

    #[test]
    fn fixture_app_js_hunts_secrets_pii_and_classifies() {
        let src = include_str!("../../../tests/fixtures/site/app.js")
            .replace("__FAKE_STRIPE__", &fake_stripe_key())
            .replace("__FAKE_GOOGLE__", &fake_google_key());
        let src = src.as_str();
        let found = hunter::hunt_with(src, "https://fixture.test/app.js", true, true);
        let rules: Vec<&str> = found.iter().map(|f| f.rule_id.as_str()).collect();

        // Live secret: Stripe live key -> live_credential (checkable)
        let stripe = found.iter().find(|f| f.rule_id == "stripe_secret").unwrap();
        let cls = verifier::classify(stripe);
        assert_eq!(cls.class, verifier::CLASS_LIVE_CREDENTIAL, "{rules:?}");
        assert!(cls.live_checkable);

        // Firebase web config -> client_safe (meant to be public)
        let fb = found.iter().find(|f| f.rule_id == "firebase_url").unwrap();
        assert_eq!(verifier::classify(fb).class, verifier::CLASS_CLIENT_SAFE);

        // Google API key in firebase context -> client_safe
        let g = found
            .iter()
            .find(|f| f.rule_id == "google_api_key")
            .unwrap();
        assert_eq!(verifier::classify(g).class, verifier::CLASS_CLIENT_SAFE);

        // PII present
        for id in [
            "pii_email",
            "pii_phone",
            "pii_credit_card",
            "pii_private_ip",
        ] {
            assert!(rules.contains(&id), "missing {id} in {rules:?}");
            let c = found.iter().find(|f| f.rule_id == id).unwrap();
            assert_eq!(verifier::classify(c).class, verifier::CLASS_PII);
        }

        // No raw secret leaks into masked/context fields — including a
        // neighbouring candidate's value slicing into this context window.
        for f in &found {
            assert!(
                !f.context.contains(&fake_stripe_key()),
                "{} context leaked raw secret",
                f.rule_id
            );
            assert!(
                !f.masked_value.contains("jane.doe@fixture-corp"),
                "{}",
                f.rule_id
            );
            for other in &found {
                if other.rule_id == f.rule_id && other.raw_value == f.raw_value {
                    continue;
                }
                // Any 12-char substring of a neighbour's raw value that is
                // NOT part of its own masked form (masked forms legitimately
                // keep e.g. an email domain visible) must not appear here.
                let raw = &other.raw_value;
                if raw.len() >= 12 {
                    for w in raw.as_bytes().windows(12) {
                        let frag = std::str::from_utf8(w).unwrap_or("");
                        if frag.is_empty() || other.masked_value.contains(frag) {
                            continue;
                        }
                        if f.context.contains(frag) {
                            panic!(
                                "{} context contains fragment of {} raw value: {:?}…context: {}",
                                f.rule_id, other.rule_id, frag, f.context
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn finds_and_masks_aws_key() {
        let findings = scan(
            &format!("const key = '{}';", fake_aws_key()),
            "https://example.com/app.js",
        );
        assert!(findings.iter().any(|f| f.rule_id == "aws_access_key"));
        let finding = findings
            .iter()
            .find(|f| f.rule_id == "aws_access_key")
            .unwrap();
        assert!(finding.masked_value.starts_with("AKIA"));
        assert!(!finding.masked_value.contains("IOSFODNN7"));
        // Stored context must not contain the raw secret.
        assert!(!finding.context.contains(&fake_aws_key()));
        assert_eq!(finding.raw_value, fake_aws_key());
    }

    #[test]
    fn entropy_is_reasonable() {
        assert!(shannon_entropy("aaaaaaaa") < 1.0);
        assert!(shannon_entropy("aB3$xY9!qW2") > 2.5);
    }

    #[test]
    fn context_redaction_covers_value_in_snippet() {
        let ctx = "apiKey: 'sk-live-1234567890abcdef'";
        let out = redact_context(ctx, "sk-live-1234567890abcdef", "sk-l…cdef");
        assert!(!out.contains("1234567890"));
        assert!(out.contains("sk-l…cdef"));
    }

    #[test]
    fn neighbouring_secret_is_scrubbed_from_context() {
        // Firebase candidate's context window reaches the next line's
        // Stripe key; the stored context must not contain it.
        let src = format!(
            "databaseURL: 'https://demo-123.firebaseio.com' }};\nconst stripeKey = '{}';",
            fake_stripe_key()
        );
        let findings = scan(&src, "https://x/app.js");
        let fb = findings
            .iter()
            .find(|f| f.rule_id == "firebase_url")
            .unwrap();
        assert!(
            !fb.context.contains(&fake_stripe_key()),
            "neighbour secret leaked: {}",
            fb.context
        );
        assert!(!fb.context.contains("sk_live_"));
    }
}
