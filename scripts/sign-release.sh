#!/usr/bin/env bash
# Publish's sign job: the only place the signing key is used. Runs nothing but coreutils and gpg, on files the other
# jobs hand over.
#
#   scripts/sign-release.sh <release files dir> <repositories dir> <out dir>
#
# Writes <out>/SHA256SUMS (the checksums of the release files) and SHA256SUMS.asc, and for each repository
# <repositories>/<name>/ that scripts/apt-repo.sh or pacman-repo.sh prepared, the signatures its `sign` file asks for,
# as <out>/<name>/<file>.sig (detach), <out>/<name>/<dir>/InRelease (clearsign) or <out>/<name>/<file>.gpg (armor).
# A package it signs for a repository must be one of the release files, byte for byte.
#
# Needs the key in gpg's keyring, its passphrase in GPG_PASSPHRASE.
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 <release files dir> <repositories dir> <out dir>" >&2
  exit 2
fi
release=$1 repos=$2 out=$3
mkdir -p "${out}"

gpg_() { gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 "$@" <<<"${GPG_PASSPHRASE}"; }

(cd "${release}" && sha256sum -- *) >"${out}/SHA256SUMS"
gpg_ --armor --detach-sign --output "${out}/SHA256SUMS.asc" "${out}/SHA256SUMS"
cat "${out}/SHA256SUMS"

for dir in "${repos}"/*/; do
  name=$(basename "${dir}")
  [[ -f "${dir}/sign" ]] || continue
  while read -r mode file; do
    [[ -n "${mode}" ]] || continue
    # Only files of the repository's own directory.
    if [[ "${file}" != */* || "${file}" == /* || "${file}" == *..* || ! -f "${dir}/${file}" || -L "${dir}/${file}" ]]; then
      echo "::error::${name}: refusing to sign ${file}"
      exit 1
    fi
    if [[ "${file}" == *.pkg.tar.zst || "${file}" == *.deb ]]; then
      sum=$(sha256sum <"${dir}/${file}" | cut -d' ' -f1)
      if ! grep -qxF "${sum}" < <(cut -d' ' -f1 "${out}/SHA256SUMS"); then
        echo "::error::${name}: ${file} is not one of the release files"
        exit 1
      fi
    fi
    mkdir -p "${out}/${name}/$(dirname "${file}")"
    case "${mode}" in
      detach) gpg_ --detach-sign --no-armor --output "${out}/${name}/${file}.sig" "${dir}/${file}" ;;
      clearsign) gpg_ --clearsign --output "${out}/${name}/$(dirname "${file}")/InRelease" "${dir}/${file}" ;;
      armor) gpg_ --armor --detach-sign --output "${out}/${name}/${file}.gpg" "${dir}/${file}" ;;
      *)
        echo "::error::${name}: unknown signature ${mode}"
        exit 1
        ;;
    esac
    echo "${name}: signed ${file} (${mode})"
  done <"${dir}/sign"
done
