#!/usr/bin/env bash
# Checks a Portcullis binary is what the release files promise: for the given architecture,
# linked dynamically against glibc with the system's loader, needing no glibc symbol newer
# than 2.28, and carrying the list of crates it is built from (cargo-auditable's .dep-v0
# section, which `cargo audit bin` and SBOM scanners read). Runs on any architecture (it only
# reads the file), with binutils.
#
#   scripts/check-binary.sh <x86_64|aarch64> <binary>
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <x86_64|aarch64> <binary>" >&2
  exit 2
fi
arch=$1 binary=$2
glibc=2.28
case "${arch}" in
  x86_64) machine='Advanced Micro Devices X86-64' loader=/lib64/ld-linux-x86-64.so.2 ;;
  aarch64) machine=AArch64 loader=/lib/ld-linux-aarch64.so.1 ;;
  *) echo "unknown architecture: ${arch}" >&2 && exit 2 ;;
esac

fail() {
  echo "${binary}: $*" >&2
  exit 1
}

readelf -hW "${binary}" | grep -qE "^ +Machine: +${machine}$" || fail "not an ${arch} binary"
interpreter=$(readelf -lW "${binary}" | sed -n 's/.*\[Requesting program interpreter: \(.*\)\]/\1/p')
[[ ${interpreter} == "${loader}" ]] || fail "its loader is '${interpreter}', not ${loader}"
mapfile -t libs < <(readelf -dW "${binary}" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
printf '%s\n' "${libs[@]}" | grep -qxF libc.so.6 || fail "not linked against glibc"
# Only glibc's own libraries: anything else (a C library a -sys crate found with pkg-config,
# say) would be one more thing the systems it runs on must have, in a compatible version.
for lib in "${libs[@]}"; do
  [[ ${lib} =~ ^(libc|libm|libpthread|libdl|librt)\.so\.[0-9]+$|^ld-linux[-a-z0-9_]*\.so\.[0-9]+$ ]] \
    || fail "needs ${lib}, which isn't part of glibc"
done
newest=$(readelf -VW "${binary}" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -n 1)
[[ $(printf '%s\n' "${newest}" "${glibc}" | sort -V | tail -n 1) == "${glibc}" ]] \
  || fail "needs glibc ${newest}, newer than ${glibc}"
readelf -SW "${binary}" | grep -q ' \.dep-v0 ' \
  || fail "has no list of its dependencies (build it with cargo auditable)"
echo "${binary}: ${arch}, ${loader}, ${libs[*]}, glibc ${newest}"
