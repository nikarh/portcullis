#!/usr/bin/env bash
# Runs every scenario. Runs as root inside the test VM; use e2e/run.sh from the host.
#
#   suite.sh
#   E2E_SCENARIOS="icc egress" suite.sh   only those scenarios
set -uo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

SCENARIOS=(
  default-deny
  egress
  hostname
  names
  names-mask
  icc
  dns-labels
  published-port
  invalid-labels
  policy-file
  restart
  spoofing
  bypass
  fast-start
  monitor-start
  slow-docker
  recreate
  shared-namespace
  reused-namespace
  default-bridge
  dns-inspection
  hostname-refresh
  monitor
  events
  alerts
  checks
  flood
  domains
  patterns
  multicast
  updates
  boot
)

# E2E_SCENARIOS="icc egress" runs only those.
if [[ -n "${E2E_SCENARIOS:-}" ]]; then
  read -ra SCENARIOS <<<"${E2E_SCENARIOS}"
fi

if [[ ${EUID} -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

# Remove anything a previous, interrupted run may have left behind.
remove_leftovers() {
  nft delete table inet portcullis 2>/dev/null
  nft delete table bridge portcullis 2>/dev/null
  nft delete table inet pc_trace 2>/dev/null
  nft delete table bridge pc_trace 2>/dev/null
  return 0
}

setup() {
  remove_leftovers
  log "setting up the outside network"
  "${E2E_DIR}/outside.sh" up || exit 1

  # The kernel sends at most about six ICMP errors in a row to one address, then one a
  # second. A batch of checks that are all rejected for the same container would lose
  # rejections to that, and time out. Checks are about the rules, not the rate limit.
  ICMP_RATELIMIT="$(sysctl -n net.ipv4.icmp_ratelimit)"
  sysctl -qw net.ipv4.icmp_ratelimit=0

  # Hostname rules in lazy mode resolve on the Docker host.
  sed -i '/# portcullis-e2e$/d' /etc/hosts
  printf '198.51.100.3 api.test # portcullis-e2e\n198.51.100.4 other.test # portcullis-e2e\n' >>/etc/hosts

  log "building the tester image"
  docker build -q -t "${TESTER_IMAGE}" "${E2E_DIR}/images/tester" >/dev/null || exit 1
}

teardown() {
  stop_portcullis 2>/dev/null
  "${E2E_DIR}/outside.sh" down
  sed -i '/# portcullis-e2e$/d' /etc/hosts
  [[ -n "${ICMP_RATELIMIT:-}" ]] && sysctl -qw "net.ipv4.icmp_ratelimit=${ICMP_RATELIMIT}"
  return 0
}

# assert_cleaned_up <description>: neither table is left.
assert_cleaned_up() {
  local leftovers=()
  nft list table inet portcullis >/dev/null 2>&1 && leftovers+=("inet table")
  nft list table bridge portcullis >/dev/null 2>&1 && leftovers+=("bridge table")
  if ((${#leftovers[@]})); then
    fail "$1 (left behind: ${leftovers[*]})"
  else
    pass "$1"
  fi
}

# By default the rules stay when Portcullis stops, until `portcullis cleanup`.
assert_kept_then_cleaned_up() {
  if nft list table inet portcullis >/dev/null 2>&1 \
    && nft list table bridge portcullis >/dev/null 2>&1; then
    pass "rules kept on shutdown"
  else
    fail "rules kept on shutdown"
  fi
  "${PORTCULLIS_BIN}" cleanup >/dev/null || fail "portcullis cleanup failed"
  assert_cleaned_up "portcullis cleanup removes the rules"
}

setup
trap teardown EXIT

if start_portcullis; then
  for scenario in "${SCENARIOS[@]}"; do
    run_scenario "${scenario}"
  done
  stop_portcullis
  assert_kept_then_cleaned_up
fi

log "deny action drop"
DENY_ACTION=drop
if start_portcullis --on-exit remove; then
  for scenario in egress icc; do
    run_scenario "${scenario}"
  done
  stop_portcullis
  assert_cleaned_up "rules removed on shutdown with --on-exit remove"
fi
DENY_ACTION=reject

if ((FAILURES > 0)); then
  log "${FAILURES} of ${CHECKS} checks failed; Portcullis log: ${PORTCULLIS_LOG}"
  exit 1
fi
log "all ${CHECKS} checks passed"
