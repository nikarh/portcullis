When adding dependencies to the project don't edit files - use package managers to always get the latest version.
Commit your changes. Use conventional commits. Split logical changes to individual commits.
Before committing run fmt, clippy and tests.

Commit messages, pull requests, code, tests and docs describe bugs and their fixes, in general terms: what goes
wrong, under which conditions, and what changed. Never frame them around a particular deployment, server, run or
data set ("on my server", "the proxy on that host did X", "from these logs"), and don't carry over its details:
its names of containers and networks, addresses, domains, or what runs where. Well-known software is fine in
examples (a Traefik reverse proxy, a Postgres database), as long as the example isn't a copy of someone's setup.

## Documentation

The documentation is the Starlight site in `site/` (pages in `site/src/content/docs/`), published to GitHub Pages
with a version per release and one for `main`. The README is only an overview that links to it.

- Every change to behaviour updates the docs in the same commit or pull request: labels in `policy/` (and the table in
  `policy/overview.md`), settings in `reference/configuration.md` (and `dist/config.toml`, and the `--help` text in
  `src/main.rs`), events and fields in `reference/events.md`, limitations in `limits/`. `project/docs.md` lists
  what goes where.
- Internal links are site-absolute without the version, with a trailing slash: `[egress](/policy/egress/)`.
- Write like the existing pages: plain, precise, engineer to engineer; no marketing. Don't document behaviour the code
  doesn't have.
- Before committing docs changes run `mise run docs:build`: it fails on broken links and anchors.
- `site/package.json` `overrides` force fixed versions of vulnerable transitive dependencies whose dependents
  haven't caught up yet (css-select and css-what under svgo). Drop an override once the dependent requires a fixed
  version itself.
- `mise run docs` serves the site locally with live reload.
- Released docs are frozen when a release is published (`.github/workflows/docs.yml`, `scripts/docs-publish.sh`);
  don't edit the `gh-pages` branch by hand.
