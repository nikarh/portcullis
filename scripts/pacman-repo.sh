#!/usr/bin/env bash
# Adds Arch Linux packages of Portcullis to a pacman repository kept in a GitHub release,
# whose assets pacman reads as Server = https://github.com/<repo>/releases/download/<tag>.
#
#   scripts/pacman-repo.sh prepare <release tag> <builds to keep, 0 for all> <dir> <package.pkg.tar.zst>...
#   scripts/pacman-repo.sh upload <release tag> <dir>
#
# The release holds the repository database (portcullis.db, portcullis.files) and the packages under the names pacman
# expects (portcullis-0.1.0-1-x86_64.pkg.tar.zst), all signed. Older packages stay in the release, so they can be
# installed with pacman -U, unless <builds to keep> is set: then the newest that many of each package are kept. A
# version that is in the release already is left as it is: a package must not change under a name pacman may have
# cached.
#
# In three steps, so that the signing key and a token that can write are never where the tools run (see Publish):
#
# - prepare (repo-add and bsdtar from pacman, gh with a read-only token) writes to <dir>: new/ the packages to add,
#   index/ the new database, sign (what to sign: `detach <file>` for <file>.sig), delete (assets to remove after the
#   upload) and base (the database asset it started from); only nothing-to-add if every package is there already.
# - Publish's sign job adds the signatures next to the files.
# - upload (gh with a token that can write) uploads them, if the database is still the one prepare started from.
#
# With BUILT_FROM (the tag or commit the package was built from), upload moves the release's tag there.
set -euo pipefail

repo=portcullis

assets_of() {
  gh api "repos/${GH_REPO}/releases/tags/$1" --jq '.assets | sort_by(.created_at) | .[] | "\(.id) \(.name)"' \
    2>/dev/null || true
}

prepare() {
  if [[ $# -lt 4 ]]; then
    echo "usage: $0 prepare <release tag> <builds to keep, 0 for all> <dir> <package.pkg.tar.zst>..." >&2
    exit 2
  fi
  local tag=$1 keep=$2 dir=$3
  shift 3
  mkdir -p "${dir}/new" "${dir}/index"
  : >"${dir}/sign"
  : >"${dir}/delete"

  local listing assets
  listing=$(assets_of "${tag}")
  assets=$(cut -d' ' -f2- <<<"${listing}")
  awk -v db="${repo}.db" '$2 == db { print $1 }' <<<"${listing}" >"${dir}/base"

  local names=() added=()
  work=$(mktemp -d)
  trap 'rm -rf "${work}"' EXIT
  for pkg in "$@"; do
    local info name file
    info=$(bsdtar -xOf "${pkg}" .PKGINFO)
    field() { sed -n "s/^$1 = //p" <<<"${info}"; }
    name=$(field pkgname)
    file="${name}-$(field pkgver)-$(field arch).pkg.tar.zst"
    if grep -qxF "${file}" <<<"${assets}"; then
      echo "${file} is in ${tag} already, leaving it as it is"
      continue
    fi
    cp "${pkg}" "${dir}/new/${file}"
    echo "detach new/${file}" >>"${dir}/sign"
    added+=("${dir}/new/${file}") names+=("${name}")
  done
  if ((${#added[@]} == 0)); then
    # Only a note, so that the directory is never empty.
    rm -rf "${dir:?}"/*
    echo "Every package is in ${tag} already" >"${dir}/nothing-to-add"
    return
  fi

  if grep -qxF "${repo}.db" <<<"${assets}"; then
    gh release download "${tag}" --dir "${work}" --pattern "${repo}.db" --pattern "${repo}.files"
    mv "${work}/${repo}.db" "${work}/${repo}.db.tar.gz"
    mv "${work}/${repo}.files" "${work}/${repo}.files.tar.gz"
  fi
  # A republished older release isn't put back.
  repo-add --prevent-downgrade "${work}/${repo}.db.tar.gz" "${added[@]}"
  for name in "${repo}.db" "${repo}.files"; do
    cp "${work}/${name}.tar.gz" "${dir}/index/${name}"
    echo "detach index/${name}" >>"${dir}/sign"
  done

  if ((keep > 0)); then
    for name in $(printf '%s\n' "${names[@]}" | sort -u); do
      # <name>-<pkgver>-<pkgrel>-<arch>: no other package's.
      local pattern="^${name//./\\.}-[^-]+-[^-]+-[^-]+\\.pkg\\.tar\\.zst\$" old
      mapfile -t old < <(grep -E "${pattern}" <<<"${assets}" | head -n "-$((keep - 1))")
      for file in "${old[@]}"; do
        echo "${file} goes, more than ${keep} builds old"
        echo "${file}" >>"${dir}/delete"
        if grep -qxF "${file}.sig" <<<"${assets}"; then
          echo "${file}.sig" >>"${dir}/delete"
        fi
      done
    done
  fi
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
    gh release create "${tag}" --prerelease --latest=false --title "pacman repository (${tag})" \
      --notes "The \`${repo}\` pacman repository, see https://portcullis.arhipov.net/start/installation/. Updated by the Publish workflow."
  fi
  # Another run may have changed the database since prepare read it: its packages would be lost.
  local base
  base=$(assets_of "${tag}" | awk -v db="${repo}.db" '$2 == db { print $1 }')
  if [[ "${base}" != "$(cat "${dir}/base")" ]]; then
    echo "::error::${tag}'s database changed since it was prepared; run Publish again"
    exit 1
  fi
  # The packages first, so the database never lists a file that isn't there.
  gh release upload "${tag}" "${dir}"/new/*
  gh release upload "${tag}" --clobber "${dir}"/index/*
  while IFS= read -r file; do
    [[ -n "${file}" ]] || continue
    echo "removing ${file}"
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
