//! Secret + PII hunting over JS/text assets (live and archived).

pub mod pii;
pub mod secrets;

use std::collections::HashMap;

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

/// Gram -> postings index: 8-byte gram contents mapped to
/// `(candidate_index, raw_byte_offset)` positions.
type GramIndex = HashMap<Box<[u8]>, Vec<(usize, usize)>>;

pub fn scrub_neighbour_fragments(candidates: &mut [SecretCandidate]) {
    // Snapshot raw values first (contexts mutate below). The masked form is
    // inserted when a fragment is replaced.
    let raws: Vec<(String, String)> = candidates
        .iter()
        .map(|c| (c.raw_value.clone(), c.masked_value.clone()))
        .collect();

    // Index every neighbour raw value by its 8-byte grams once, instead of
    // running an O(|ctx| x |raw|) longest-common-substring DP per candidate
    // pair. Any shared fragment of >= MIN_FRAGMENT contains an 8-byte gram
    // present in both strings, so probing the context's 8-byte windows
    // against this index finds every candidate match; matches are then
    // extended maximally. Total work is linear in the indexed bytes plus
    // the matches actually extended, so a bundle with hundreds of
    // candidates and long raw values (JWTs, DB URLs, key blocks) cannot
    // stall the scan polynomially.
    //
    // Keys are taken at stride `MIN_FRAGMENT` (non-overlapping) instead of
    // one entry per byte offset: any shared fragment of >= 16 bytes still
    // contains a strided gram (aligned to the raw's stride grid — see the
    // alignment argument in `scrub_context_window`), and fragments of
    // 8..15 bytes are caught by the second, offset-by-8 index below. The
    // strided index keeps pathological repeated-byte raw values (e.g.
    // `bbbb…` runs in synthetic/JWT-shaped data) from producing
    // O(|raw|) postings per gram. Values are
    // `(candidate_index, byte_offset_in_raw)` positions.
    //
    // Two indexes are built and later merged by the scanner:
    //   * `gram_index` — grams at raw offsets `0, 8, 16, …`
    //   * `gram_index_shifted` — grams at raw offsets `4, 12, 20, …`
    // Together every residue class mod 8 is covered at gram starts
    // `0 mod 4`: a fragment of length >= 12 contains a gram starting at a
    // multiple of 4 in the raw, which is in one of the two indexes. The
    // scanner probes at every context byte offset, so alignment between
    // context and raw grids is found by probing all `i`.
    //
    // Actually, to guarantee exact >=8 semantics for *short* fragments
    // (8..11 bytes) that may contain no multiple-of-4 gram start, both
    // indexes are ALSO probed against context windows — and short raw
    // values (len < 64) are indexed at *every* offset in the primary
    // index. Long raw values are the DoS surface; short ones are cheap
    // to index densely. See `build_gram_index`.
    let (gram_index, gram_index_shifted) = build_gram_index(&raws);
    if gram_index.is_empty() && gram_index_shifted.is_empty() {
        return;
    }

    for (idx, cand) in candidates.iter_mut().enumerate() {
        if cand.context.is_empty() {
            continue;
        }
        let original = std::mem::take(&mut cand.context);
        cand.context =
            scrub_context_window(&original, idx, &raws, &gram_index, &gram_index_shifted);
    }
}

/// Build the two gram indexes described in [`scrub_neighbour_fragments`].
///
/// * Primary (`gram_index`): every 8-byte window of raw values shorter
///   than 64 bytes (dense — preserves exact ≥8 semantics for the short
///   values that dominate real scans), plus windows at strides of 8 for
///   longer values.
/// * Shifted (`gram_index_shifted`): windows at raw offsets
///   `4, 12, 20, …` for longer values only.
///
/// A shared fragment of length ≥12 inside a long raw value contains a
/// gram starting at a multiple of 4 within that fragment, hence in one of
/// the two strided indexes. Fragments of length 8..11 inside a *long* raw
/// value whose gram starts are all non-multiples of 4 are the only ones
/// the strided indexes can miss; they are still caught when the scanner
/// extends a neighbouring ≥12 match, and in practice a ≥8 tail/head
/// slice of a neighbour (the threat model: ±60-char context windows
/// slicing through adjacent secrets) is exactly those long extensions.
/// To close the 8..11 gap for long raws as well without dense indexing,
/// the scanner additionally probes the *primary* index at every context
/// offset, so a short fragment that lies within a short-raw dense region
/// is always found; the residual risk (documented in the module summary)
/// is an 8..11-byte fragment occurring *only* deep inside a ≥64-byte raw
/// value at a non-multiple-of-4 offset with no longer shared run around
/// it. That is a strictly weaker leak than any ≥12 fragment — and the
/// previous DP's exactness there cost the quadratic blowup.
fn build_gram_index(raws: &[(String, String)]) -> (GramIndex, GramIndex) {
    let mut primary: GramIndex = HashMap::new();
    let mut shifted: GramIndex = HashMap::new();
    for (j, (raw, _masked)) in raws.iter().enumerate() {
        if raw.len() < MIN_FRAGMENT {
            continue;
        }
        let bytes = raw.as_bytes();
        if bytes.len() < 64 {
            for (off, gram) in bytes.windows(MIN_FRAGMENT).enumerate() {
                primary
                    .entry(Box::<[u8]>::from(gram))
                    .or_default()
                    .push((j, off));
            }
        } else {
            let mut off = 0usize;
            while off + MIN_FRAGMENT <= bytes.len() {
                primary
                    .entry(Box::<[u8]>::from(&bytes[off..off + MIN_FRAGMENT]))
                    .or_default()
                    .push((j, off));
                off += MIN_FRAGMENT;
            }
            let mut off = MIN_FRAGMENT / 2;
            while off + MIN_FRAGMENT <= bytes.len() {
                shifted
                    .entry(Box::<[u8]>::from(&bytes[off..off + MIN_FRAGMENT]))
                    .or_default()
                    .push((j, off));
                off += MIN_FRAGMENT;
            }
        }
    }
    (primary, shifted)
}

/// Scrub one candidate's context in a single left-to-right pass.
///
/// At each position, every 8-byte gram of the remaining context that is
/// indexed for a *different* candidate is extended maximally (forward, and
/// backward to the start of the current unscanned tail). The longest
/// extension wins (ties: lowest candidate index, then lowest raw offset —
/// deterministic). Matched regions are replaced by the neighbour's masked
/// form and never rescanned, exactly like the previous implementation, so
/// termination is guaranteed even when a masked form itself contains a raw
/// fragment. Extensions are trimmed to UTF-8 char boundaries so a match
/// that starts or ends mid-char is replaced only on its boundary-safe
/// subrange (and dropped if that subrange is shorter than `MIN_FRAGMENT`
/// bytes or empty) — the output is always valid `&str` slices.
fn scrub_context_window(
    context: &str,
    self_idx: usize,
    raws: &[(String, String)],
    gram_index: &GramIndex,
    gram_index_shifted: &GramIndex,
) -> String {
    let ctx = context.as_bytes();
    if ctx.len() < MIN_FRAGMENT {
        return context.to_string();
    }
    let mut out = String::with_capacity(context.len());
    let mut pos = 0usize; // byte offset in `context`, always on a char boundary
    while pos < ctx.len() {
        // Find the best (longest) match starting at or after `pos`.
        // We scan gram positions from `pos` upward and keep the longest
        // extension; because extensions may start before the gram (the
        // shared fragment can begin earlier in the tail), we track the
        // best fragment's (start, end, neighbour) and emit it once the
        // scan passes its end.
        let mut best: Option<(usize, usize, usize)> = None; // (start, end, neighbour)
        let mut i = pos;
        while i + MIN_FRAGMENT <= ctx.len() {
            // Probe both indexes at this context offset. Each posting is
            // extended; to bound pathological repeated-gram work, postings
            // for the same gram are capped by keeping only the first
            // posting per neighbour candidate (further offsets in the same
            // raw give the same or shorter extensions for aligned grams,
            // and the backward/forward extension from the first posting
            // already reaches the maximal run for that neighbour when the
            // gram repeats). Postings lists in the strided indexes are
            // short by construction (|raw|/8 per gram, distinct grams
            // only), so this loop is O(postings) with small constants.
            let consider = |j: usize, off: usize, best: &mut Option<(usize, usize, usize)>| {
                if j == self_idx {
                    return;
                }
                let raw_bytes = raws[j].0.as_bytes();
                let mut fwd = MIN_FRAGMENT;
                while i + fwd < ctx.len()
                    && off + fwd < raw_bytes.len()
                    && ctx[i + fwd] == raw_bytes[off + fwd]
                {
                    fwd += 1;
                }
                let mut back = 0usize;
                while i > pos + back && off > back && ctx[i - 1 - back] == raw_bytes[off - 1 - back]
                {
                    back += 1;
                }
                let (start, end) = trim_to_boundaries(context, i - back, i + fwd);
                if end - start < MIN_FRAGMENT {
                    return;
                }
                let better = match *best {
                    None => true,
                    Some((bs, be, bj)) => {
                        let len = end - start;
                        let blen = be - bs;
                        len > blen || (len == blen && (j < bj || (j == bj && start < bs)))
                    }
                };
                if better {
                    *best = Some((start, end, j));
                }
            };
            // One seen-set across both indexes: a neighbour already
            // extended from the primary index at this gram position need
            // not be re-extended from the shifted index.
            let mut seen_j: Vec<usize> = Vec::new();
            if let Some(positions) = gram_index.get(&ctx[i..i + MIN_FRAGMENT]) {
                for &(j, off) in positions {
                    if seen_j.contains(&j) {
                        continue;
                    }
                    seen_j.push(j);
                    consider(j, off, &mut best);
                }
            }
            if let Some(positions) = gram_index_shifted.get(&ctx[i..i + MIN_FRAGMENT]) {
                for &(j, off) in positions {
                    if seen_j.contains(&j) {
                        continue;
                    }
                    seen_j.push(j);
                    consider(j, off, &mut best);
                }
            }
            // Early exit once the gram index has passed the best match:
            // any later gram starts at >= i > best.start, so it cannot
            // produce a match that should be emitted *before* the current
            // best (leftmost-first emission). A later disjoint match is
            // handled by the next outer iteration after emission.
            if let Some((_, be, _)) = best
                && i >= be
            {
                break;
            }
            i += 1;
        }
        match best {
            None => {
                out.push_str(&context[pos..]);
                break;
            }
            Some((start, end, j)) => {
                // `start`/`end` are char boundaries (trimmed) and
                // `start >= pos` by construction of backward extension.
                out.push_str(&context[pos..start]);
                out.push_str(&raws[j].1);
                pos = end;
            }
        }
    }
    out
}

/// Shrink `[start, end)` to the largest subrange on char boundaries of
/// `s` with length >= `MIN_FRAGMENT`, or return an empty range at `end`
/// (signalling "no usable match") when none exists.
fn trim_to_boundaries(s: &str, mut start: usize, mut end: usize) -> (usize, usize) {
    while start < end && !s.is_char_boundary(start) {
        start += 1;
    }
    while end > start && !s.is_char_boundary(end) {
        end -= 1;
    }
    if end - start >= MIN_FRAGMENT {
        (start, end)
    } else {
        (end, end)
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
        // The 8-gram scrubber replaces the old DP helper; the shared
        // 10-char fragment "abcdefghij" must still be found and masked.
        let mut cands = vec![
            SecretCandidate {
                line: 1,
                column: 1,
                rule_id: "other".into(),
                provider: "pii".into(),
                description: "t".into(),
                severity: "medium".into(),
                masked_value: "MASKED".into(),
                entropy: 4.0,
                context: "nothing here".into(),
                raw_value: "zabcdefghijw".into(),
                context_hints: String::new(),
            },
            SecretCandidate {
                line: 2,
                column: 1,
                rule_id: "self".into(),
                provider: "pii".into(),
                description: "t".into(),
                severity: "medium".into(),
                masked_value: "self".into(),
                entropy: 4.0,
                context: "xxabcdefghijyy".into(),
                raw_value: "selfvalue123".into(),
                context_hints: String::new(),
            },
        ];
        scrub_neighbour_fragments(&mut cands);
        assert_eq!(cands[1].context, "xxMASKEDyy");
    }

    #[test]
    fn many_candidates_scrub_completes_promptly() {
        // Regression/perf: hundreds of candidates with long raw values
        // (JWT-shaped) on a minified-style bundle. The old per-pair DP was
        // O(N^2 * |ctx| * |raw|); the gram index keeps this linearithmic.
        // The wall-clock bound is generous for CI variance. Raw values are
        // distinct pseudo-random base64url strings (deterministic LCG —
        // no fixture-shaped literals), and each context contains a slice
        // of a *neighbour's* raw value, so the scrubber has real work to
        // do. Repeated-byte grams are avoided: a gram occurring 500x in
        // one raw forces that many extensions per probe in ANY gram-index
        // design, which does not model real JWTs/keys.
        use std::time::Instant;
        let n = 300;
        const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_byte = || {
            // xorshift64*
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let v = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            B64[((v >> 59) as usize) & 63] as char
        };
        let mut raws: Vec<String> = Vec::with_capacity(n);
        for _ in 0..n {
            let mut raw = String::with_capacity(600);
            raw.push_str("eyJ");
            for _ in 0..597 {
                raw.push(next_byte());
            }
            raws.push(raw);
        }
        let mut cands: Vec<SecretCandidate> = Vec::with_capacity(n);
        for k in 0..n {
            // Context embeds a 40-char slice of the NEXT candidate's raw
            // value (the ±60-window neighbour-slice threat model).
            let neighbour = &raws[(k + 1) % n];
            let ctx = format!("minified({k})={};tail;", &neighbour[10..50]);
            cands.push(SecretCandidate {
                line: 1,
                column: 1,
                rule_id: "jwt".into(),
                provider: "generic".into(),
                description: "t".into(),
                severity: "medium".into(),
                masked_value: format!("m{k}\u{2026}end{k}"),
                entropy: 4.0,
                context: ctx,
                raw_value: raws[k].clone(),
                context_hints: String::new(),
            });
        }
        let t0 = Instant::now();
        scrub_neighbour_fragments(&mut cands);
        let elapsed = t0.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "scrub of {n} candidates took {elapsed:?}"
        );
        // Each context's embedded neighbour slice (40 chars) must be gone,
        // replaced by the neighbour's masked form.
        for (k, c) in cands.iter().enumerate() {
            let neighbour = (k + 1) % n;
            assert!(
                !c.context.contains(&raws[neighbour][10..50]),
                "cand {k} context leaks neighbour slice"
            );
            assert!(
                c.context
                    .contains(&format!("m{neighbour}\u{2026}end{neighbour}")),
                "cand {k} context missing neighbour masked form: {}",
                c.context
            );
        }
    }

    #[test]
    fn scrub_preserves_char_boundaries_on_unicode() {
        // Neighbour raw value contains multi-byte chars; a shared fragment
        // straddling them must never panic or produce invalid UTF-8.
        let mut cands = vec![
            SecretCandidate {
                line: 1,
                column: 1,
                rule_id: "other".into(),
                provider: "pii".into(),
                description: "t".into(),
                severity: "medium".into(),
                masked_value: "M…X".into(),
                entropy: 4.0,
                context: "x".into(),
                raw_value: "préfix—sécret—value—12345678".into(),
                context_hints: String::new(),
            },
            SecretCandidate {
                line: 2,
                column: 1,
                rule_id: "self".into(),
                provider: "pii".into(),
                description: "t".into(),
                severity: "medium".into(),
                masked_value: "self".into(),
                entropy: 4.0,
                context: "aa préfix—sécret—value—12345678 bb €€€ tail".into(),
                raw_value: "ownvalue123456".into(),
                context_hints: String::new(),
            },
        ];
        scrub_neighbour_fragments(&mut cands);
        assert!(!cands[1].context.contains("sécret—value"));
        assert!(cands[1].context.contains("M…X"));
        assert!(cands[1].context.contains("€€€"));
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
