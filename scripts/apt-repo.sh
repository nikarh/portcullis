#!/usr/bin/env bash
# Adds Debian packages of Portcullis to an apt repository kept in a GitHub release, in the
# flat format (no dists/ and pool/, which a release can't have), which apt reads as
#
#   Types: deb
#   URIs: https://github.com/<repo>/releases/download/<tag>/
#   Suites: ./
#
#   scripts/apt-repo.sh prepare <release tag> <builds to keep, 0 for all> <dir> <package.deb>...
#   scripts/apt-repo.sh upload <release tag> <dir>
#
# The release holds the index (Packages, Packages.gz, Release, signed as InRelease and Release.gpg) and the packages,
# under names GitHub keeps as they are (no ~ or +): 0.1.0~dev207.abc1234 is in portcullis_0.1.0-dev207.abc1234_amd64.deb,
# 0.1.0+dev207… in portcullis_0.1.0.dev207…. The index lists every package in the release, so any of them installs with
# apt install portcullis=<version>; only the newest <builds to keep> are kept if that is set. A version that is in the
# release already is left as it is.
#
# In three steps, so that the signing key and a token that can write are never where the tools run (see Publish):
#
# - prepare (dpkg-deb, apt-ftparchive from apt-utils, gh with a read-only token) writes to <dir>: new/ the packages to
#   add, index/ the new index, sign (what to sign: `clearsign index/Release` for InRelease, `armor index/Release` for
#   Release.gpg), delete (assets to remove after the upload) and base (the index asset it started from); only
#   nothing-to-add if every package is there already.
# - Publish's sign job adds the signatures.
# - upload (gh with a token that can write) uploads them, if the index is still the one prepare started from.
#
# With BUILT_FROM (the tag or commit the package was built from), upload moves the release's tag there.
set -euo pipefail

assets_of() {
  gh api "repos/${GH_REPO}/releases/tags/$1" --jq '.assets | sort_by(.created_at) | .[] | "\(.id) \(.name)"' \
    2>/dev/null || true
}

prepare() {
  if [[ $# -lt 4 ]]; then
    echo "usage: $0 prepare <release tag> <builds to keep, 0 for all> <dir> <package.deb>..." >&2
    exit 2
  fi
  local tag=$1 keep=$2 dir=$3
  shift 3
  mkdir -p "${dir}/new" "${dir}/index"

  local listing assets
  listing=$(assets_of "${tag}")
  assets=$(cut -d' ' -f2- <<<"${listing}")

  local added=()
  for deb in "$@"; do
    local name version file
    name=$(dpkg-deb -f "${deb}" Package)
    version=$(dpkg-deb -f "${deb}" Version | tr '~+' '-.')
    file="${name}_${version}_$(dpkg-deb -f "${deb}" Architecture).deb"
    if grep -qxF "${file}" <<<"${assets}"; then
      echo "${file} is in ${tag} already, leaving it as it is"
      continue
    fi
    cp "${deb}" "${dir}/new/${file}"
    added+=("${file}")
  done
  if ((${#added[@]} == 0)); then
    # Only a note, so that the directory is never empty.
    rm -rf "${dir:?}"/*
    echo "Every package is in ${tag} already" >"${dir}/nothing-to-add"
    return
  fi
  awk '$2 == "Packages" { print $1 }' <<<"${listing}" >"${dir}/base"

  # The packages of the builds beyond the newest <keep>, counting the new one. A build is a version, with a package for
  # each architecture.
  local removed=()
  if ((keep > 0)); then
    build() { sed -E 's/^[^_]+_//; s/_[^_]+\.deb$//'; }
    local new_builds old_builds drop
    new_builds=$(printf '%s\n' "${added[@]}" | build | sort -u)
    mapfile -t old_builds < <(grep -E '\.deb$' <<<"${assets}" | build | awk '!seen[$0]++' | grep -vxF "${new_builds}" || true)
    drop=$((${#old_builds[@]} + $(wc -l <<<"${new_builds}") - keep))
    if ((drop > 0)); then
      mapfile -t removed < <(grep -E '\.deb$' <<<"${assets}" | grep -F -f <(printf '_%s_\n' "${old_builds[@]:0:drop}"))
    fi
  fi
  printf '%s\n' "${removed[@]}" | sed '/^$/d' >"${dir}/delete"

  work=$(mktemp -d)
  trap 'rm -rf "${work}"' EXIT
  if grep -qxF Packages <<<"${assets}"; then
    gh release download "${tag}" --dir "${work}" --pattern Packages
  else
    : >"${work}/Packages"
  fi
  # Paragraph by paragraph: drop the removed packages, then add the new ones.
  {
    printf '%s\n' "${removed[@]}" | awk '
      NR == FNR { if ($0 != "") drop["Filename: " $0] = 1; next }
      { keep = 1; n = split($0, lines, "\n"); for (i = 1; i <= n; i++) if (lines[i] in drop) keep = 0 }
      keep { print $0 "\n" }
    ' - RS= "${work}/Packages"
    (cd "${dir}/new" && apt-ftparchive packages .) | sed 's|^Filename: \./|Filename: |'
  } >"${dir}/index/Packages"
  gzip -9n <"${dir}/index/Packages" >"${dir}/index/Packages.gz"
  (
    cd "${dir}/index"
    apt-ftparchive \
      -o APT::FTPArchive::Release::Origin=Portcullis \
      -o APT::FTPArchive::Release::Label=Portcullis \
      -o "APT::FTPArchive::Release::Description=Portcullis (${tag})" \
      release . >"${work}/Release"
  )
  mv "${work}/Release" "${dir}/index/Release"
  printf 'clearsign index/Release\narmor index/Release\n' >"${dir}/sign"
}

upload() {
  if [[ $# -ne 2 ]]; then
    echo "usage: $0 upload <release tag> <dir>" >&2
    exit 2
  fi
  local tag=$1 dir=$2
  if [[ ! -f "${dir}/base" ]]; then
    echo "Nothing to add to ${tag}"
    return
  fi
  if ! gh release view "${tag}" >/dev/null 2>&1; then
    # A pre-release, so that releases/latest stays the newest vX.Y.Z.
    gh release create "${tag}" --prerelease --latest=false --title "apt repository (${tag})" \
      --notes "The Portcullis apt repository, see https://portcullis.arhipov.net/start/installation/. Updated by the Publish workflow."
  fi
  # Another run may have changed the index since prepare read it: its packages would be lost.
  local base
  base=$(assets_of "${tag}" | awk '$2 == "Packages" { print $1 }')
  if [[ "${base}" != "$(cat "${dir}/base")" ]]; then
    echo "::error::${tag}'s index changed since it was prepared; run Publish again"
    exit 1
  fi
  # The packages first, so the index never lists a file that isn't there.
  gh release upload "${tag}" "${dir}"/new/*
  gh release upload "${tag}" --clobber "${dir}"/index/*
  while IFS= read -r file; do
    [[ -n "${file}" ]] || continue
    echo "removing ${file}, more than the builds to keep"
    gh release delete-asset "${tag}" "${file}" --yes
  done <"${dir}/delete"

  # The release's tag points at the build the repository got last: `gh release create` puts it where main was when the
  # repository was first made, and it would stay there.
  if [[ -n "${BUILT_FROM:-}" ]]; then
    local commit
    commit=$(gh api "repos/${GH_REPO}/commits/${BUILT_FROM}" --jq .sha)
    gh api -X PATCH "repos/${GH_REPO}/git/refs/tags/${tag}" -f sha="${commit}" -F force=true >/dev/null
    echo "${tag} now points at ${commit} (${BUILT_FROM})"
  fi
}

case "${1:-}" in
  prepare | upload)
    command=$1
    shift
    "${command}" "$@"
    ;;
  *)
    echo "usage: $0 prepare|upload ..." >&2
    exit 2
    ;;
esac
