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

use super::secrets::{SecretCandidate, mask, redact_context_cached};
use std::collections::HashMap;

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
    // Optional parens must be balanced: `(415)` or bare `415`, never
    // `(415` or `415)`. The previous `\‍(?\d{3}\)?` accepted both
    // unbalanced forms. Note the regex can still find a bare `415 …`
    // *inside* `(415 …` at an offset; `bounded_digits` rejects a match
    // immediately preceded by `(` (or followed by `)`) for exactly that
    // reason. The country-code prefix separator stays optional so bare
    // continuous 11-digit NANP (`14155550132`) and `+`-prefixed E.164
    // (`+919876543210`) still match as single spans; the `12..=15` digit
    // rule in `valid_phone` then requires the leading `+`.
    Regex::new(r"\+?\d{0,3}[\s.\-]?(?:\(\d{3}\)|\d{3})[\s.\-]?\d{3}[\s.\-]?\d{4}")
        .expect("phone regex")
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
    let mut scrub_cache: Option<HashMap<String, String>> = Some(HashMap::new());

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
        let context = redact_context_cached(&raw_context, value, &masked, &mut scrub_cache);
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
        if !valid_phone(&digits, value.starts_with('+')) {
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

    // US SSNs (skip spans already claimed by a Luhn-valid card: a card's
    // dashed groups can contain an SSN-shaped prefix, e.g.
    // `123-45-6789-0000-007` is one 16-digit card, not card + SSN).
    for cap in SSN_RE.captures_iter(source) {
        let Some(m) = cap.get(1) else { continue };
        if card_spans
            .iter()
            .any(|&(s, e)| m.start() < e && m.end() > s)
        {
            continue;
        }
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
    // Remember accepted (start, end) spans on the *compact* value so a
    // shorter spaced/compact duplicate of the same IBAN — or a trailing
    // fragment absorbed into a longer match — is not reported twice,
    // while two distinct IBANs in one file are each kept.
    let mut accepted_iban: Vec<(usize, usize, String)> = Vec::new();
    for (start, raw) in &iban_candidates {
        let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.len() < 15 || compact.len() > 34 || !iban_mod97_ok(&compact) {
            continue;
        }
        let end = *start + raw.len();
        if accepted_iban
            .iter()
            .any(|(s, e, c)| c == &compact || (*start < *e && end > *s))
        {
            continue;
        }
        accepted_iban.push((*start, end, compact.clone()));
        push(
            "pii_iban",
            "IBAN (mod-97 valid)",
            "high",
            raw,
            *start,
            mask(&compact),
        );
    }

    // Private / internal IPs. Octets are range-checked (the regex's
    // `\d{1,3}` happily accepts e.g. `192.168.999.1`). Loopback inside a
    // URL (`wss://127.0.0.1:8080/socket`) is kept at `low` severity: it is
    // a real internal endpoint reference, and the low rank keeps it from
    // flooding the top of the report.
    for cap in PRIVATE_IP_RE.captures_iter(source) {
        let Some(m) = cap.get(1) else { continue };
        let value = m.as_str();
        if !valid_ipv4(value) {
            continue;
        }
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
    // Paren neighbours: a match starting right after `(` matched the
    // bare-area-code alternative *inside* an unbalanced `(415 …` form
    // (the balanced `(415)` form matches including the parens, at the
    // earlier offset), and a match ending right before `)` is the
    // `415)…` trailing-paren form's head. Reject both.
    !matches!(before, Some(c) if c.is_ascii_digit() || c == '(')
        && !matches!(after, Some(c) if c.is_ascii_digit() || c == ')')
}

fn is_noise_email(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if let Some((local, domain)) = lower.split_once('@') {
        if NOISE_DOMAINS.contains(&domain) {
            return true;
        }
        // Reserved documentation/example domains and their subdomains:
        // `example.com`, `foo.example.com`, `mail.example.org`, any
        // `*.example` TLD (RFC 2606 reserves `.example`), `*.test`,
        // `*.localhost` / `localhost`. Without the subdomain/TLD rules,
        // `user@mail.example.org` and `jane@fixture-corp.example`
        // slipped through as "real" PII. Subdomain matching is on label
        // boundaries (`ends_with(".example.com")`), never bare
        // `contains`, so e.g. `notexample.com` stays a real domain.
        if domain == "example"
            || domain.ends_with(".example")
            || NOISE_DOMAINS
                .iter()
                .any(|d| *d != "localhost" && domain.ends_with(&format!(".{d}")))
            || domain == "localhost"
            || domain.ends_with(".localhost")
            || domain.ends_with(".test")
        {
            return true;
        }
        if matches!(
            local,
            "test" | "example" | "user" | "admin" | "noreply" | "no-reply"
        ) && (domain.starts_with("example")
            || domain.ends_with(".test")
            || domain == "localhost"
            || domain.ends_with(".example"))
        {
            return true;
        }
        if local.contains("example") || local.starts_with("test") && domain.ends_with(".test") {
            return true;
        }
    }
    false
}

fn valid_phone(digits: &str, has_plus: bool) -> bool {
    // Why 12–15 digit bare strings were dropped: an unformatted 12–15
    // digit run in JS is far more often an epoch-ms timestamp (13 digits),
    // a snowflake/numeric id, or a hex-ish constant than a phone number.
    // E.164 mandates the leading `+` for international numbers, so
    // 12–15 digit candidates are now accepted only when explicitly
    // `+`-prefixed (i.e. the regex matched a leading `+`). 10-digit
    // national numbers and 11-digit `1…` (NANP country code) stay accepted
    // bare, as they were. This kills the epoch-ms FP class
    // (`1745267890123`) while keeping `+44…`/`+91…` numbers.
    match digits.len() {
        10 => true,
        11 => digits.starts_with('1') || has_plus,
        12..=15 => has_plus,
        _ => false,
    }
}

fn valid_ipv4(value: &str) -> bool {
    let mut parts = value.split('.');
    for _ in 0..4 {
        let Some(octet) = parts.next() else {
            return false;
        };
        if octet.is_empty()
            || octet.len() > 3
            || !octet.bytes().all(|b| b.is_ascii_digit())
            || octet.parse::<u16>().map(|v| v > 255).unwrap_or(true)
        {
            return false;
        }
    }
    parts.next().is_none()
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

    #[test]
    fn phone_rejects_epoch_ms_and_bare_long_ids_accepts_e164() {
        // 13-digit epoch-ms timestamps are ubiquitous in JS bundles; the
        // old validator accepted every 12-15 digit string as a "phone".
        let ts = "1745267890123";
        let found = scan(&format!("const t={ts};"), "https://x/app.js");
        assert!(
            found.iter().all(|f| f.rule_id != "pii_phone"),
            "epoch-ms flagged as phone: {:?}",
            found.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
        // 12-digit bare id likewise rejected; `+`-prefixed E.164 kept.
        let found = scan("const id='123456789012';", "https://x/app.js");
        assert!(found.iter().all(|f| f.rule_id != "pii_phone"));
        let found = scan("const p='+919876543210';", "https://x/app.js");
        assert!(
            found.iter().any(|f| f.rule_id == "pii_phone"),
            "E.164 missed: {:?}",
            found.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
        // 10-digit national and 11-digit NANP still detected bare.
        let found = scan(
            "const p='4155550132'; const q='14155550132';",
            "https://x/app.js",
        );
        assert_eq!(found.iter().filter(|f| f.rule_id == "pii_phone").count(), 2);
    }

    #[test]
    fn phone_parens_must_be_balanced() {
        // `(415 555-0132` and `415) 555-0132` are not phone numbers; the
        // old regex `\(?\d{3}\)?` accepted both unbalanced forms.
        for bad in ["(415 555-0132", "415) 555-0132"] {
            let found = scan(&format!("tel '{bad}'"), "https://x/app.js");
            assert!(
                found.iter().all(|f| f.rule_id != "pii_phone"),
                "unbalanced-paren form accepted: {bad}"
            );
        }
        for good in ["(415) 555-0132", "+1 (415) 555-0132"] {
            let found = scan(&format!("tel '{good}'"), "https://x/app.js");
            assert!(
                found.iter().any(|f| f.rule_id == "pii_phone"),
                "balanced form missed: {good}"
            );
        }
    }

    #[test]
    fn ssn_inside_luhn_card_not_double_reported() {
        // One 16-digit Luhn-valid card whose dashed prefix is SSN-shaped.
        // Previously reported as both card and SSN.
        let found = scan("pay '123-45-6789-0000-007';", "https://x/app.js");
        assert!(
            found.iter().any(|f| f.rule_id == "pii_credit_card"),
            "card missed: {:?}",
            found.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
        assert!(
            found.iter().all(|f| f.rule_id != "pii_ssn"),
            "SSN double-reported inside card span"
        );
        // A standalone SSN is still reported.
        let found = scan("ssn '123-45-6789';", "https://x/app.js");
        assert!(found.iter().any(|f| f.rule_id == "pii_ssn"));
    }

    #[test]
    fn iban_two_distinct_and_duplicate_spaced_compact() {
        // Two distinct mod-97-valid IBANs in one file: both reported.
        let src = "a='GB29 NWBK 6016 1331 9268 19'; b='DE89370400440532013000';";
        let found = scan(src, "https://x/app.js");
        let ibans: Vec<_> = found.iter().filter(|f| f.rule_id == "pii_iban").collect();
        assert_eq!(
            ibans.len(),
            2,
            "ibans: {:?}",
            ibans.iter().map(|f| &f.masked_value).collect::<Vec<_>>()
        );
        // Same IBAN in spaced and compact form: reported exactly once
        // (longest match wins; duplicate suppressed by span overlap).
        let src = "a='GB29NWBK60161331926819'; b='GB29 NWBK 6016 1331 9268 19';";
        let found = scan(src, "https://x/app.js");
        assert_eq!(found.iter().filter(|f| f.rule_id == "pii_iban").count(), 1);
    }

    #[test]
    fn email_noise_covers_example_subdomains_and_tld() {
        for noise in [
            "jane.doe@fixture-corp.example",
            "user@mail.example.org",
            "a@foo.example.com",
            "user@test.localhost",
        ] {
            assert!(is_noise_email(noise), "{noise} should be noise");
            let found = scan(&format!("mail '{noise}'"), "https://x/app.js");
            assert!(
                found.iter().all(|f| f.rule_id != "pii_email"),
                "{noise} reported as PII"
            );
        }
        // Real domains that merely contain the substring stay reported.
        for real in ["jane@notexample.com", "jane@real-company.io"] {
            assert!(!is_noise_email(real), "{real} wrongly filtered");
        }
    }

    #[test]
    fn private_ip_octets_range_checked_and_loopback_kept_low() {
        let found = scan("bad '192.168.999.1';", "https://x/app.js");
        assert!(found.iter().all(|f| f.rule_id != "pii_private_ip"));
        // Loopback inside a WebSocket URL is an internal-endpoint
        // reference: kept, but at low severity only.
        let found = scan("sock='wss://127.0.0.1:8080/socket';", "https://x/app.js");
        let ip = found
            .iter()
            .find(|f| f.rule_id == "pii_private_ip")
            .expect("loopback in URL missed");
        assert_eq!(ip.severity, "low");
        let found = scan("host='http://10.0.4.21:8080/admin';", "https://x/app.js");
        let ip = found
            .iter()
            .find(|f| f.rule_id == "pii_private_ip")
            .expect("private IP in URL missed");
        assert_eq!(ip.severity, "medium");
    }

    #[test]
    fn digit_boundaries_at_string_edges() {
        // `bounded_digits` uses chars on both sides; at the string edges
        // there is no neighbour char, so the match must still be accepted
        // (and a phone flush against digits must be rejected).
        let found = scan("4155550132", "https://x/app.js");
        assert!(
            found.iter().any(|f| f.rule_id == "pii_phone"),
            "edge phone missed"
        );
        let found = scan("94155550132777", "https://x/app.js");
        assert!(
            found.iter().all(|f| f.rule_id != "pii_phone"),
            "digit-flanked run reported as phone"
        );
        assert!(bounded_digits("4155550132", 0, 10));
        assert!(!bounded_digits("94155550132777", 1, 11));
        assert!(bounded_digits("x4155550132y", 1, 11));
    }
}
