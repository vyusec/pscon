# Changelog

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
