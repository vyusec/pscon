//! Secret + PII hunting over JS/text assets (live and archived).

pub mod pii;
pub mod secrets;

use secrets::SecretCandidate;

/// Run every hunter over one asset's text and merge the results.
/// Secrets and PII share the `SecretCandidate` shape (`provider == "pii"`
/// for PII rules) so storage/reporting stays uniform.
pub fn hunt(source: &str, asset_url: &str) -> Vec<SecretCandidate> {
    hunt_with(source, asset_url, true, true)
}

/// Like [`hunt`] but honours the per-scan toggles. After merging, stored
/// context snippets are scrubbed of any *neighbouring* candidate's raw
/// value fragments (see [`scrub_neighbour_fragments`]).
pub fn hunt_with(
    source: &str,
    asset_url: &str,
    secrets_on: bool,
    pii_on: bool,
) -> Vec<SecretCandidate> {
    let mut out = Vec::new();
    if secrets_on {
        out.extend(secrets::scan(source, asset_url));
    }
    if pii_on {
        out.extend(pii::scan(source, asset_url));
    }
    scrub_neighbour_fragments(&mut out);
    out
}

/// A candidate's ±60-char context window can slice through a *neighbouring*
/// matched secret (only its tail/head visible), so the regex-based scrub
/// — which needs the full pattern — misses it. This pass removes any
/// ≥`MIN_FRAGMENT`-char substring shared between a candidate's context
/// and any other candidate's raw value, replacing it with that value's
/// masked form. Own value is already fully redacted by construction
/// (its span is inside its own window), so only cross-candidate
/// fragments matter here.
const MIN_FRAGMENT: usize = 8;

pub fn scrub_neighbour_fragments(candidates: &mut [SecretCandidate]) {
    // Snapshot raw values first (contexts mutate below).
    let raws: Vec<(String, String)> = candidates
        .iter()
        .map(|c| (c.raw_value.clone(), c.masked_value.clone()))
        .collect();
    for (idx, cand) in candidates.iter_mut().enumerate() {
        for (j, (raw, masked)) in raws.iter().enumerate() {
            if j == idx || raw.len() < MIN_FRAGMENT {
                continue;
            }
            // Single left-to-right pass per neighbour: matched regions are
            // replaced and never rescanned. (Repeating replace-and-search
            // would loop forever when the masked form itself contains a
            // raw fragment, e.g. `j***@example.com` contains
            // `@example.com` from the raw email.)
            let mut rebuilt = String::with_capacity(cand.context.len());
            let mut rest = cand.context.as_str();
            loop {
                let Some((start, len)) = longest_common_fragment(rest, raw, MIN_FRAGMENT) else {
                    rebuilt.push_str(rest);
                    break;
                };
                let end = start + len;
                if !rest.is_char_boundary(start) || !rest.is_char_boundary(end) {
                    rebuilt.push_str(rest);
                    break;
                }
                rebuilt.push_str(&rest[..start]);
                rebuilt.push_str(masked);
                rest = &rest[end..];
            }
            cand.context = rebuilt;
        }
    }
}

/// Longest substring of `needle` (len ≥ `min`) occurring in `haystack`.
/// Straightforward DP over byte positions; contexts and raw values are
/// short (≤ a few hundred bytes), so this is cheap.
fn longest_common_fragment(haystack: &str, needle: &str, min: usize) -> Option<(usize, usize)> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if h.is_empty() || n.is_empty() {
        return None;
    }
    let mut best: (usize, usize) = (0, 0); // (start in haystack, len)
    let mut prev = vec![0u16; n.len()];
    let mut cur = vec![0u16; n.len()];
    for (i, &hb) in h.iter().enumerate() {
        cur.iter_mut().for_each(|v| *v = 0);
        for (j, &nb) in n.iter().enumerate() {
            if hb == nb {
                let v = if i == 0 || j == 0 { 1 } else { prev[j - 1] + 1 };
                cur[j] = v;
                let len = v as usize;
                if len >= min && len > best.1 {
                    best = (i + 1 - len, len);
                }
            }
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    if best.1 >= min { Some(best) } else { None }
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


    #[test]
    fn neighbour_fragment_scrubbed_from_context() {
        // Email candidate on line 2; its context window reaches back into
        // the tail of the Stripe key on line 1.
        let mut cands = vec![
            SecretCandidate {
                line: 1,
                column: 1,
                rule_id: "stripe_secret".into(),
                provider: "stripe".into(),
                description: "t".into(),
                severity: "critical".into(),
                masked_value: "sk_l…U1iO".into(),
                entropy: 4.0,
                context: "const stripeKey = 'sk_l…U1iO';".into(),
                raw_value: fake_stripe_key(),
                context_hints: String::new(),
            },
            SecretCandidate {
                line: 2,
                column: 1,
                rule_id: "pii_email".into(),
                provider: "pii".into(),
                description: "t".into(),
                severity: "medium".into(),
                masked_value: "j***@fixture-corp.example".into(),
                entropy: 4.0,
                context: "e_51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO'; const contactEmail = 'j***@fixture-corp.example';".into(),
                raw_value: "jane.doe@fixture-corp.example".into(),
                context_hints: String::new(),
            },
        ];
        scrub_neighbour_fragments(&mut cands);
        assert!(
            !cands[1]
                .context
                .contains("51H7xK9mQ2vR8tY4wZ6pL3nB5rT8yU1iO"),
            "fragment leaked: {}",
            cands[1].context
        );
        assert!(cands[1].context.contains("sk_l…U1iO"));
    }

    #[test]
    fn longest_fragment_found() {
        let (start, len) = longest_common_fragment("xxabcdefghijyy", "zabcdefghijw", 4).unwrap();
        assert_eq!(&"xxabcdefghijyy"[start..start + len], "abcdefghij");
    }

    #[test]
    fn masked_form_containing_fragment_does_not_loop() {
        // The email's masked form (`j***@fixture-corp.example`) contains
        // `@fixture-corp.example` — an ≥8-char fragment of its own raw
        // value. Scrubbing a neighbour context that contains the raw
        // email must terminate and mask it (regression: replace-and-
        // rescan looped forever on this shape).
        let mut cands = vec![
            SecretCandidate {
                line: 1,
                column: 1,
                rule_id: "pii_email".into(),
                provider: "pii".into(),
                description: "t".into(),
                severity: "medium".into(),
                masked_value: "j***@fixture-corp.example".into(),
                entropy: 4.0,
                context: "mail 'j***@fixture-corp.example' end".into(),
                raw_value: "jane.doe@fixture-corp.example".into(),
                context_hints: String::new(),
            },
            SecretCandidate {
                line: 2,
                column: 1,
                rule_id: "stripe_secret".into(),
                provider: "stripe".into(),
                description: "t".into(),
                severity: "critical".into(),
                masked_value: "sk_l…U1iO".into(),
                entropy: 4.0,
                context: "contact jane.doe@fixture-corp.example now".into(),
                raw_value: fake_stripe_key(),
                context_hints: String::new(),
            },
        ];
        scrub_neighbour_fragments(&mut cands);
        assert!(!cands[1].context.contains("jane.doe"));
        assert!(cands[1].context.contains("j***@fixture-corp.example"));
    }
}
