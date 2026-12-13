//! PII hunting in JavaScript / text assets.
//!
//! Covers emails, phone numbers, payment cards (Luhn-checked), US SSNs,
//! IBANs and private/internal IPs. Every rule is gated by a validation step
//! (Luhn, IBAN mod-97, SSN structure) and a noise filter so minified bundles
//! don't flood the report. Values are masked before storage; the raw value
//! is kept only in memory on the candidate for redaction of context.

use std::collections::HashSet;

use once_cell::sync::Lazy;
use regex::Regex;

use super::secrets::{SecretCandidate, mask, redact_context};

/// Replace any PII-shaped substrings in `text` with masked forms.
/// Used to scrub stored context snippets (see `secrets::scrub_context`).
pub fn scrub_pii_shapes(text: &mut String) {
    fn replace_all(re: &Regex, text: &mut String, mask_fn: &dyn Fn(&str) -> String) {
        let found: Vec<(usize, usize)> = re.find_iter(text).map(|m| (m.start(), m.end())).collect();
        for (s, e) in found.into_iter().rev() {
            let raw = text[s..e].to_string();
            text.replace_range(s..e, &mask_fn(&raw));
        }
    }
    replace_all(&EMAIL_RE, text, &|v| mask_email(v));
    replace_all(&PRIVATE_IP_RE, text, &|v| mask_ip(v));
    replace_all(&SSN_RE, text, &|v| mask(v));
}

static EMAIL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b").expect("email regex")
});
// NOTE: the `regex` crate has no lookahead/lookbehind. Digit boundaries are
// enforced in code (neighbour chars must not be digits) — see `bounded_digits`.
static PHONE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\+?\d{0,3}[\s.\-]?\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}").expect("phone regex")
});
static CARD_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?:\d[ \-]?){12,18}\d").expect("card regex"));
static SSN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(\d{3}-\d{2}-\d{4})\b").expect("ssn regex"));
static IBAN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?)\b")
        .expect("iban regex")
});
static IBAN_COMPACT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b([A-Z]{2}\d{2}[A-Z0-9]{11,30})\b").expect("iban compact regex"));
static PRIVATE_IP_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"\b((?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}))\b",
    )
    .expect("private ip regex")
});

const NOISE_DOMAINS: &[&str] = &[
    "example.com",
    "example.org",
    "example.net",
    "test.com",
    "localhost",
    "domain.com",
    "yourdomain.com",
    "email.com",
    "sentry.io",
    "w3.org",
    "schema.org",
];

pub fn scan(source: &str, _asset_url: &str) -> Vec<SecretCandidate> {
    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    let mut push = |rule_id: &str,
                    description: &str,
                    severity: &str,
                    value: &str,
                    start: usize,
                    masked: String| {
        let key = (rule_id.to_string(), masked.clone());
        if !seen.insert(key) {
            return;
        }
        let line = source[..start].bytes().filter(|b| *b == b'\n').count() as u32 + 1;
        let line_start = source[..start].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let column = (start - line_start) as u32 + 1;
        let ctx_start = start.saturating_sub(60);
        let ctx_end = (start + value.len() + 60).min(source.len());
        let raw_context = source
            .get(ctx_start..ctx_end)
            .unwrap_or_default()
            .replace('\n', " ")
            .trim()
            .to_string();
        let context = redact_context(&raw_context, value, &masked);
        out.push(SecretCandidate {
            line,
            column,
            rule_id: rule_id.to_string(),
            provider: "pii".to_string(),
            description: description.to_string(),
            severity: severity.to_string(),
            masked_value: masked,
            entropy: super::secrets::shannon_entropy(value),
            context,
            raw_value: value.to_string(),
            context_hints: raw_context.to_ascii_lowercase(),
        });
    };

    // Emails
    for cap in EMAIL_RE.captures_iter(source) {
        let Some(m) = cap.get(1) else { continue };
        let value = m.as_str();
        if is_noise_email(value) {
            continue;
        }
        push(
            "pii_email",
            "Email address",
            "medium",
            value,
            m.start(),
            mask_email(value),
        );
    }

    // Cards first (Luhn + brand shape): record spans so phone detection
    // below doesn't double-report a card's digits as a phone number.
    let mut card_spans: Vec<(usize, usize)> = Vec::new();
    for m in CARD_RE.find_iter(source) {
        if !bounded_digits(source, m.start(), m.end()) {
            continue;
        }
        let value = m.as_str();
        let digits: String = value.chars().filter(|c| c.is_ascii_digit()).collect();
        if !valid_card(&digits) {
            continue;
        }
        card_spans.push((m.start(), m.end()));
        push(
            "pii_credit_card",
            "Payment card number (Luhn-valid)",
            "critical",
            value,
            m.start(),
            mask_card(&digits),
        );
    }

    // Phones (validated: 10 digits, or 11 with leading 1 / country code).
    // Digit boundaries enforced in code (no lookaround in `regex` crate).
    for m in PHONE_RE.find_iter(source) {
        if !bounded_digits(source, m.start(), m.end()) {
            continue;
        }
        if card_spans
            .iter()
            .any(|&(s, e)| m.start() < e && m.end() > s)
        {
            continue;
        }
        let value = m.as_str();
        let digits: String = value.chars().filter(|c| c.is_ascii_digit()).collect();
        if !valid_phone(&digits) {
            continue;
        }
        push(
            "pii_phone",
            "Phone number",
            "medium",
            value,
            m.start(),
            mask(&digits),
        );
    }

    // US SSNs
    for cap in SSN_RE.captures_iter(source) {
        let Some(m) = cap.get(1) else { continue };
        let value = m.as_str();
        if !valid_ssn(value) {
            continue;
        }
        push(
            "pii_ssn",
            "US Social Security number",
            "critical",
            value,
            m.start(),
            mask(value),
        );
    }

    // IBANs (mod-97). Try spaced and compact forms; prefer the longest
    // match that passes mod-97 (the spaced regex can otherwise stop early
    // at a word boundary before a trailing partial group).
    let mut iban_candidates: Vec<(usize, String)> = Vec::new();
    for cap in IBAN_RE.captures_iter(source) {
        if let Some(m) = cap.get(1) {
            iban_candidates.push((m.start(), m.as_str().to_string()));
        }
    }
    for m in IBAN_COMPACT_RE.find_iter(source) {
        iban_candidates.push((m.start(), m.as_str().to_string()));
    }
    iban_candidates.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    for (start, raw) in &iban_candidates {
        let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.len() < 15 || compact.len() > 34 || !iban_mod97_ok(&compact) {
            continue;
        }
        push(
            "pii_iban",
            "IBAN (mod-97 valid)",
            "high",
            raw,
            *start,
            mask(&compact),
        );
    }

    // Private / internal IPs
    for cap in PRIVATE_IP_RE.captures_iter(source) {
        let Some(m) = cap.get(1) else { continue };
        let value = m.as_str();
        // 127.0.0.1 is ubiquitous in bundles; keep loopback but it's low severity.
        let severity = if value.starts_with("127.") {
            "low"
        } else {
            "medium"
        };
        push(
            "pii_private_ip",
            "Private/internal IP address",
            severity,
            value,
            m.start(),
            mask_ip(value),
        );
    }

    out.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.rule_id.cmp(&b.rule_id).then_with(|| a.line.cmp(&b.line)))
    });
    out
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

/// True when the match is not immediately flanked by a digit (the `regex`
/// crate has no lookarounds, so boundaries are checked in code).
fn bounded_digits(source: &str, start: usize, end: usize) -> bool {
    let before = source[..start].chars().next_back();
    let after = source[end..].chars().next();
    !matches!(before, Some(c) if c.is_ascii_digit())
        && !matches!(after, Some(c) if c.is_ascii_digit())
}

fn is_noise_email(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if let Some((local, domain)) = lower.split_once('@') {
        if NOISE_DOMAINS.contains(&domain) {
            return true;
        }
        if matches!(
            local,
            "test" | "example" | "user" | "admin" | "noreply" | "no-reply" | "support@example.com"
        ) && (domain.starts_with("example")
            || domain.ends_with(".test")
            || domain == "localhost")
        {
            return true;
        }
        if local.contains("example") || local.starts_with("test") && domain.ends_with(".test") {
            return true;
        }
    }
    false
}

fn valid_phone(digits: &str) -> bool {
    match digits.len() {
        10 => true,
        11 => digits.starts_with('1'),
        12..=15 => true, // country codes
        _ => false,
    }
}

fn valid_card(digits: &str) -> bool {
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    luhn_ok(digits)
}

pub fn luhn_ok(digits: &str) -> bool {
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for ch in digits.chars().rev() {
        let mut d = ch.to_digit(10).unwrap_or(0);
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn valid_ssn(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    if parts.len() != 3 {
        return false;
    }
    let area: u32 = parts[0].parse().unwrap_or(0);
    let group: u32 = parts[1].parse().unwrap_or(0);
    let serial: u32 = parts[2].parse().unwrap_or(0);
    // SSA-invalid ranges: 000, 666, 900-999 area; 00 group; 0000 serial.
    if area == 0 || area == 666 || area >= 900 {
        return false;
    }
    if group == 0 || serial == 0 {
        return false;
    }
    true
}

fn iban_mod97_ok(compact: &str) -> bool {
    if compact.len() < 4 {
        return false;
    }
    let rearranged = format!("{}{}", &compact[4..], &compact[..4]);
    let mut remainder: u32 = 0;
    for ch in rearranged.chars() {
        let piece = if ch.is_ascii_digit() {
            ch.to_string()
        } else if ch.is_ascii_uppercase() {
            ((ch as u32) - ('A' as u32) + 10).to_string()
        } else {
            return false;
        };
        for d in piece.chars() {
            remainder = (remainder * 10 + d.to_digit(10).unwrap_or(0)) % 97;
        }
    }
    remainder == 1
}

fn mask_email(value: &str) -> String {
    match value.split_once('@') {
        Some((local, domain)) => {
            let head: String = local.chars().take(1).collect();
            format!("{head}***@{domain}")
        }
        None => mask(value),
    }
}

fn mask_card(digits: &str) -> String {
    let last4: String = digits
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("**** **** **** {last4}")
}

fn mask_ip(value: &str) -> String {
    // Keep first two octets visible (10.0…, 192.168…); hide host part.
    let mut parts = value.split('.');
    match (parts.next(), parts.next()) {
        (Some(a), Some(b)) => format!("{a}.{b}.x.x"),
        _ => mask(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_email_phone_card_ssn_iban_ip() {
        let src = "const a='john.doe@acme-corp.com'; const b='555-014-2288'; const c='4111 1111 1111 1111'; const d='123-45-6789'; const e='GB29 NWBK 6016 1331 9268 19'; const f='192.168.1.10';";
        let found = scan(src, "https://x/app.js");
        let ids: Vec<&str> = found.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"pii_email"), "{ids:?}");
        assert!(ids.contains(&"pii_phone"), "{ids:?}");
        assert!(ids.contains(&"pii_credit_card"), "{ids:?}");
        assert!(ids.contains(&"pii_ssn"), "{ids:?}");
        assert!(ids.contains(&"pii_iban"), "{ids:?}");
        assert!(ids.contains(&"pii_private_ip"), "{ids:?}");
    }

    #[test]
    fn rejects_noise_and_invalid() {
        let src = "x@y@example.com; 4111-1111-1111-1112; 000-00-0000; 12345";
        let found = scan(src, "https://x/app.js");
        assert!(found.iter().all(|f| f.rule_id != "pii_email"));
        assert!(found.iter().all(|f| f.rule_id != "pii_credit_card"));
        assert!(found.iter().all(|f| f.rule_id != "pii_ssn"));
    }

    #[test]
    fn luhn_and_mod97() {
        assert!(luhn_ok("4111111111111111"));
        assert!(!luhn_ok("4111111111111112"));
        assert!(iban_mod97_ok("GB29NWBK60161331926819"));
        assert!(!iban_mod97_ok("GB29NWBK60161331926818"));
    }

    #[test]
    fn context_is_redacted() {
        let src = "email: 'someone@real-company.io'";
        let found = scan(src, "https://x/app.js");
        let email = found.iter().find(|f| f.rule_id == "pii_email").unwrap();
        assert!(!email.context.contains("someone@real-company.io"));
        assert!(email.masked_value.contains("@real-company.io"));
    }
}
