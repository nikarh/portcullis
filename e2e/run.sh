#!/usr/bin/env bash
# Run the e2e suite in a disposable VM (see vm.sh). Arguments go to suite.sh.
#
#   e2e/run.sh
#   KEEP_VM=1 e2e/run.sh       leave the VM running afterwards
#   E2E_SCENARIOS=icc e2e/run.sh   run only some scenarios (and not kernel.sh)
#
# When checks fail, Portcullis's logs are copied to target/e2e-logs (E2E_LOGS).
set -euo pipefail

E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

"${E2E_DIR}/vm.sh" up
if [[ -z "${KEEP_VM:-}" ]]; then
  trap '"${E2E_DIR}/vm.sh" down' EXIT
fi
"${E2E_DIR}/vm.sh" sync
if [[ -z "${E2E_SCENARIOS:-}" ]]; then
  "${E2E_DIR}/vm.sh" ssh /home/debian/portcullis/e2e/kernel.sh
fi
status=0
"${E2E_DIR}/vm.sh" ssh sudo E2E_SCENARIOS="'${E2E_SCENARIOS:-}'" /home/debian/portcullis/e2e/suite.sh "$@" || status=$?
if ((status != 0)); then
  # Portcullis's log at each failed check (see FAILURE_LOGS in lib.sh), and its last.
  logs="${E2E_LOGS:-${E2E_DIR}/../target/e2e-logs}"
  rm -rf "${logs}"
  mkdir -p "${logs}"
  "${E2E_DIR}/vm.sh" ssh "sudo tar -C /tmp -cf - portcullis-e2e-failures portcullis-e2e.log" \
    | tar -C "${logs}" -xf - || true
  printf '[e2e] Portcullis logs of the failed checks: %s\n' "${logs}" >&2
fi
exit "${status}"
