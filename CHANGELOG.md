# Changelog

## 0.1.5 (2026-12-27)

## What's Changed
* fix(bridge): fall back to next free port and show it by @vegeta2op in https://github.com/vyusec/pscon/pull/45


**Full Changelog**: https://github.com/vyusec/pscon/compare/v0.1.4...v0.1.5

## 0.1.4 (2026-12-18)

## What's Changed
* feat(tui): simplify navigation and keep controls stable on resize by @vegeta2op in https://github.com/vyusec/pscon/pull/36


**Full Changelog**: https://github.com/vyusec/pscon/compare/v0.1.3...v0.1.4

## 0.1.3 (2026-12-16)

## What's Changed
* ci(beta): add beta branch release lane publishing prereleases by @vegeta2op in https://github.com/vyusec/pscon/pull/23
* fix(ci-beta): give tag-computation step id 'version' by @vegeta2op in https://github.com/vyusec/pscon/pull/24
* ci(beta): always preview next patch above latest stable by @vegeta2op in https://github.com/vyusec/pscon/pull/33
* feat(sources): scored historical-JS ranking, payload gate, inference, version history by @vegeta2op in https://github.com/vyusec/pscon/pull/34


**Full Changelog**: https://github.com/vyusec/pscon/compare/v0.1.2...v0.1.3

## Unreleased

- Multi-source historical hunting: opt-in Arquivo.pt (`--arquivo`) and
  Common Crawl (`--commoncrawl`) providers join the existing Wayback
  (`--archive`) source behind a shared `--archive-max` cap, with
  per-source origin labels (`archive` / `arquivo` / `commoncrawl`) on
  findings.

## 0.1.2 (2026-12-11)

## What's Changed
* ci: Rust gates (MSRV/stable, docs, release, coverage) + crates.io publish hardening by @vegeta2op in https://github.com/vyusec/pscon/pull/17
* feat(tui): refine console UI layout and styling by @vegeta2op in https://github.com/vyusec/pscon/pull/18
* fix(release): land version bump via PR so it works with protected main by @vegeta2op in https://github.com/vyusec/pscon/pull/19
* fix(release): grant prepare job pull-requests: write by @vegeta2op in https://github.com/vyusec/pscon/pull/20


**Full Changelog**: https://github.com/vyusec/pscon/compare/v0.1.1...v0.1.2

## 0.1.1 (2026-11-19)

## What's Changed
* deps: apply all open Dependabot updates together by @vegeta2op in https://github.com/vyusec/pscon/pull/11

## New Contributors
* @vegeta2op made their first contribution in https://github.com/vyusec/pscon/pull/11

**Full Changelog**: https://github.com/vyusec/pscon/commits/v0.1.1

## 0.1.0

- Initial crates.io release, published November 7, 2026. Later connector fixes are awaiting a new registry release.
