#!/usr/bin/env bash
# Builds the .deb and Arch Linux packages of a Portcullis binary, with nfpm (see mise.toml), and
# its release archive.
#
#   scripts/package.sh <x86_64|aarch64> <binary> <output dir>
#
# The version is the binary's own (portcullis --version). A build of main (0.1.0-dev.205+abc1234:
# the commits up to it, and the commit) is packaged with that number, so each build of main is
# newer than the one before, and after the release of its base version if that is out already
# (Cargo.toml keeps it until the next release PR), or before:
#
#              released v0.1.0          no v0.1.0 yet
#   deb    0.1.0+dev205.abc1234     0.1.0~dev205.abc1234
#   Arch   0.1.0.dev205.abc1234     0.1.0dev205.abc1234
#
# (Arch versions can't have + or -.)
# Outputs portcullis_<amd64|arm64>.deb, portcullis-<arch>.pkg.tar.zst and
# portcullis-<arch>-linux-gnu.tar.gz, names that don't change between versions, like the
# other release files, and the archive's SBOM, portcullis-<arch>-linux-gnu.tar.gz.spdx.json
# (Syft's reading of the list of crates the binary carries; needs syft and jq).
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 <x86_64|aarch64> <binary> <output dir>" >&2
  exit 2
fi
arch=$1 binary=$2 out=$3
case "${arch}" in
  x86_64) goarch=amd64 ;;
  aarch64) goarch=arm64 ;;
  *) echo "unknown architecture: ${arch}" >&2 && exit 2 ;;
esac

cd "$(dirname "$0")/.."
stage=target/package
rm -rf "${stage}"
mkdir -p "${stage}"
install -m 0755 "${binary}" "${stage}/portcullis"
# The unit runs the binary where the packages put it.
sed 's|/usr/local/bin/portcullis|/usr/bin/portcullis|' dist/portcullis.service >"${stage}/portcullis.service"
grep -q '^ExecStart=/usr/bin/portcullis$' "${stage}/portcullis.service"

# Debian's package starts the service on install, so its config starts in monitor mode.
awk '
  /^#monitor = false$/ {
    print "# The Debian package starts Portcullis as soon as it is installed, so it starts in"
    print "# monitor mode. Set this to false to enforce the policies of enforced networks."
    print "monitor = true"
    found = 1
    next
  }
  { print }
  END { exit !found }
' dist/config.toml >"${stage}/config-deb.toml"

version=$("${stage}/portcullis" --version | awk '{print $2}')
if [[ "${version}" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-dev\.([0-9]+)\+([0-9a-f]+)$ ]]; then
  base=${BASH_REMATCH[1]} build="dev${BASH_REMATCH[2]}.${BASH_REMATCH[3]}"
  if git ls-remote --exit-code --tags origin "refs/tags/v${base}" >/dev/null; then
    deb_version="${base}+${build}" arch_version="${base}.${build}"
  else
    deb_version="${base}~${build}" arch_version="${base}${build}"
  fi
elif [[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  deb_version=${version} arch_version=${version}
else
  echo "can't package version ${version}" >&2
  exit 1
fi
echo "packaging ${version} as ${deb_version} (deb) and ${arch_version} (Arch)"

export PORTCULLIS_ARCH=${goarch}
mkdir -p "${out}"
PORTCULLIS_VERSION=${deb_version} nfpm package --config dist/packaging/nfpm.yaml \
  --packager deb --target "${out}/portcullis_${goarch}.deb"
PORTCULLIS_VERSION=${arch_version} nfpm package --config dist/packaging/nfpm.yaml \
  --packager archlinux --target "${out}/portcullis-${arch}.pkg.tar.zst"

# The archive is flat (no directory), so `curl -L <url> | tar xz portcullis` takes the binary
# alone. It has the unit and config as they are in dist/, for /usr/local/bin, the README, the
# changelog and the licenses. The same bytes for the same binary and commit: owners, order,
# times and gzip's header are fixed.
archive=target/archive
rm -rf "${archive}"
mkdir -p "${archive}"
install -m 0755 "${binary}" "${archive}/portcullis"
install -m 0644 dist/portcullis.service dist/config.toml README.md CHANGELOG.md LICENSE-MIT LICENSE-APACHE "${archive}/"
mtime=$(git log -1 --format=%ct 2>/dev/null || echo 0)
mapfile -t files < <(cd "${archive}" && ls)
tar --owner=0 --group=0 --numeric-owner --sort=name --mtime="@${mtime}" -C "${archive}" -cf - "${files[@]}" \
  | gzip -9n >"${out}/portcullis-${arch}-linux-gnu.tar.gz"

# The archive's SBOM (SPDX): the crates the binary is built from, read from the list
# cargo-auditable embeds in it.
sbom=${out}/portcullis-${arch}-linux-gnu.tar.gz.spdx.json
SYFT_CHECK_FOR_APP_UPDATE=false syft scan -q "${out}/portcullis-${arch}-linux-gnu.tar.gz" -o "spdx-json=${sbom}"
jq -e '[.packages[] | select(.name == "portcullis")] | length == 1' "${sbom}" >/dev/null \
  || { echo "${sbom} doesn't list the portcullis crate" >&2; exit 1; }
