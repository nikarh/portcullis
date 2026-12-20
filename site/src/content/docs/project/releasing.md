---
title: Releasing
description: How releases, builds of main, packages, repositories and docs are published, and the one-time setup behind them.
sidebar:
  order: 3
---

## How a release happens

1. Run the **Create a release PR** workflow (Actions → Create a release PR → patch / minor / major). It bumps the
   version in `Cargo.toml`, regenerates `CHANGELOG.md` with git-cliff from the conventional commits, and opens a pull
   request titled `Release vX.Y.Z` with the release notes as its body.
2. Review and merge it. The **Release** workflow tags the merge commit, creates the GitHub release with the notes,
   and starts Publish and Docs.
3. The **Publish** workflow builds Portcullis for x86_64 and aarch64 with
   [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild), linked against glibc 2.28 so that it runs on
   glibc 2.28 or newer and with the list of crates it is built from embedded
   ([cargo-auditable](https://github.com/rust-secure-code/cargo-auditable), for `cargo audit bin` and SBOM scanners),
   checks that it needs nothing newer, no library besides glibc's and has that list (`scripts/check-binary.sh`), runs the tests, packages the binary as `.deb` and Arch Linux packages with
   [nfpm](https://nfpm.goreleaser.com/) and as a `.tar.gz` with its SBOM, `<archive>.spdx.json` by
   [Syft](https://github.com/anchore/syft) (`scripts/package.sh`, config in `dist/packaging/`), checks that the `.deb` installs, starts and purges, signs GitHub attestations of the provenance of the archive and
   the packages and of the archive's SBOM (`actions/attest`, see
   [Verifying downloads](/start/installation/#attestations)), writes `SHA256SUMS` and its GPG signature, and
   uploads everything to the release. It publishes only a tag whose commit is on `main`.
4. The **Docs** workflow builds the documentation from the tag and publishes it as `/vX.Y.Z/` on GitHub
   Pages, where it stays; the site's root then redirects to it. See [Writing the docs](/project/docs/#versions).

Every push to `main` also updates the `latest` pre-release (the **Latest** workflow): the tag moves to the new
commit, the notes list the unreleased changes, and Publish uploads the same files, signed the same way, with the
version marked as a build of main (`0.1.1-dev.205+abc1234`: the number of commits on `main` and the commit, from
`PORTCULLIS_VERSION_SUFFIX`). Its packages take that number (`0.1.1+dev205.abc1234` once v0.1.1 is out,
`0.1.1~dev205.abc1234` before), so each build of main is newer than the one before. It is never marked as GitHub's
latest release, so `releases/latest` keeps pointing at the newest `vX.Y.Z`.

Publish then adds the Arch Linux packages to the `portcullis` pacman repositories (`scripts/pacman-repo.sh`), kept in
pre-releases of their own: `pacman-x86_64` and `pacman-aarch64` for releases, `pacman-latest-x86_64` and
`pacman-latest-aarch64` for builds of main. Each holds the repository database (`portcullis.db`, `portcullis.files`)
and the packages under versioned names (`portcullis-0.1.0-1-x86_64.pkg.tar.zst`), all signed with the release signing
key. Older packages stay: every release, and the newest 100 builds of main. A version that is there already is never
replaced, since pacman caches packages by name. The pre-releases are created on the first publish.

Likewise the Debian packages go to the apt repositories (`scripts/apt-repo.sh`), one pre-release each with both
architectures: `apt` for releases and `apt-latest` for builds of main. They are flat repositories (`Suites: ./`, no
`dists/` and `pool/`, which a release can't have): the index (`Packages`, `Packages.gz`, `Release`, signed as
`InRelease` and `Release.gpg`) lists every package in the release, so older versions install with
`apt install portcullis=<version>`. The packages are named so that GitHub keeps the name (`~` and `+` in the version
become `-` and `.`). After an update the job checks that apt, set up as in [Installation](/start/installation/), sees the new version.

Both get the packages Publish has just built, the same bytes as the release files, and are signed in the same job as
`SHA256SUMS`. If a repository changed while Publish ran (another run added to it first), its upload stops rather than
lose that run's packages: run Publish again by hand with the tag (`gh workflow run publish.yml -f tag=v0.1.1`).
Versions the repositories have already are left as they are. Publishing a release again fails for tags from before
the archives had SBOMs (v0.5.2 and older), whose scripts make none.

Asset names never change, so `https://github.com/nikarh/portcullis/releases/latest/download/<name>` always points at
the newest file:

| Asset | Contents |
| --- | --- |
| `portcullis-x86_64-linux-gnu.tar.gz`, `portcullis-aarch64-linux-gnu.tar.gz` | The binary, the systemd unit, the config file, the README, the changelog and the licenses, with no directory |
| `portcullis-x86_64-linux-gnu.tar.gz.spdx.json`, `portcullis-aarch64-linux-gnu.tar.gz.spdx.json` | The SBOM of each archive (SPDX 2.3 JSON, by Syft): the crates its binary is built from |
| `portcullis_amd64.deb`, `portcullis_arm64.deb` | Debian / Ubuntu packages |
| `portcullis-x86_64.pkg.tar.zst`, `portcullis-aarch64.pkg.tar.zst` | Arch Linux packages |
| `portcullis.service` | The systemd unit |
| `SHA256SUMS`, `SHA256SUMS.asc` | Checksums of all of the above and their detached GPG signature |

Dependabot proposes an update only once it is a week old, and its pull requests are merged by the **Auto-merge**
workflow once every required check is green, except updates of GitHub Actions, which are merged by hand.

### Credentials

The workflows act with their own `GITHUB_TOKEN`, which is good for one repository and one run: no credential outlives
a run or reaches another repository. Its events start no workflows, so each workflow starts the next itself: Release
calls Publish and starts Docs, Latest calls Publish, and Create a release PR approves the checks of the pull request it
opens (GitHub holds them for approval, as an outside contributor's).

Publish keeps the tools apart from the credentials, one per job: the builds and the repositories' new indexes (cargo,
zig, nfpm, syft, pacman's and apt's tools) are made with a read-only token and no secrets; the attestations (GitHub's
OIDC token, `actions/attest`), the signing (`scripts/sign-release.sh`: gpg, with no token at all) and the upload
(`gh`, `contents: write`) each get only what they need, and run nothing else. Likewise Create a release PR bumps the
version and writes the changelog with a read-only token, and pushes the branch and opens the pull request in a job
that runs only git and gh.

## One-time setup

### The `release` environment

The `release` environment (Settings → Environments) only allows the `main` branch and `v*` tags, and holds the signing
key, used by Publish's sign job alone:

| Secret | Value |
| --- | --- |
| `GPG_PRIVATE_KEY` | ASCII armored private key that signs `SHA256SUMS` and the apt and pacman repositories |
| `GPG_PASSPHRASE` | Its passphrase |

### GPG signing key

"Portcullis releases" (`33DD9B9FB720453D48136F2EB90B594ECF87B58B`, ed25519, until 2029-11-01) is in the
maintainer's GPG keyring, its passphrase in the desktop keyring (`secret-tool lookup service portcullis-release-gpg`).
It was made and set up like this:

```sh
secret-tool store --label "Portcullis release signing key passphrase" service portcullis-release-gpg
gpg --quick-generate-key "Portcullis releases <nikarh@users.noreply.github.com>" ed25519 sign 3y
gpg --armor --export-secret-keys "Portcullis releases" | gh secret set GPG_PRIVATE_KEY --env release
secret-tool lookup service portcullis-release-gpg | gh secret set GPG_PASSPHRASE --env release
gpg --armor --export "Portcullis releases" > docs/signing-key.asc
```

Before it expires, extend it (`gpg --quick-set-expire`), and update the secret and `docs/signing-key.asc`.

### Actions policy

The repository allows only GitHub's own actions, actions by verified creators and the third party actions in
[`.github/allowed-actions.txt`](https://github.com/nikarh/portcullis/blob/main/.github/allowed-actions.txt), and requires every action to be pinned to a full
commit SHA. Every workflow refers to actions as `owner/action@<40 hex SHA> # vX.Y.Z`; Dependabot updates the SHA and
the version comment together. `scripts/check-actions.sh` (run in CI) fails when a workflow uses an action that isn't
pinned or isn't allowed. Adding a third party action: add it to `allowed-actions.txt`, pin it, and add it to the
repository's allowed actions as well (Settings → Actions → General).

### Dependabot

Dependabot updates actions, cargo dependencies and the docs site's npm packages weekly, each once its release is a week
old (`cooldown`): a compromised release is usually found and pulled within days. The **Auto-merge** workflow
squash-merges its pull requests once every required check of the `main` ruleset is green, except GitHub Actions
updates (branches `dependabot/github_actions/*`): actions run next to the release credentials, so those are merged by
hand after a look at what changed. If GitHub refuses to merge one that changes workflow files, add a fine-grained
token as the `DEPENDABOT_MERGE_TOKEN` repository secret (Contents, Pull requests and Workflows: write).
