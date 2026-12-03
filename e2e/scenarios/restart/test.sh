# Containers that exist before Portcullis starts are picked up at startup.
wait_managed "$(svc_ip app net)"
stop_portcullis

# By default the rules stay in force while Portcullis is stopped.
blocked "still restricted while Portcullis is stopped" tcp app 198.51.100.5 80
allowed "listed address while Portcullis is stopped" tcp app 198.51.100.3 80
# A container that starts meanwhile has no rules yet: it can't send at all, even where its
# labels would allow it.
late_container() {
  docker run --rm --network "${PROJECT}_net" \
    --label portcullis.egress.tcp=ip:198.51.100.3,tcp:80 \
    "${TESTER_IMAGE}" nc -v -w 3 198.51.100.3 80 </dev/null 2>&1
}
expect_late_container_cut_off() {
  local output
  output="$(late_container)"
  printf '%s\n' "${output}"
  ! grep -q succeeded <<<"${output}"
}
check "cut off: a container that starts while Portcullis is stopped" expect_late_container_cut_off
flush_checks

# `portcullis cleanup` removes the rules.
"${PORTCULLIS_BIN}" cleanup >/dev/null
allowed "unrestricted after portcullis cleanup" tcp app 198.51.100.5 80
flush_checks

start_portcullis
wait_managed "$(svc_ip app net)"
allowed "listed address after restart" tcp app 198.51.100.3 80
blocked "unlisted address after restart" tcp app 198.51.100.5 80

# Its tables removed by something else while it is stopped, with containers running. The
# saved rules have no container's: their packets wait for its first update, then pass it.
# Connections opened all along the start (unrestricted before it, held while the saved
# rules are in place, then through the container's rules) all get through.
flush_checks
stop_portcullis
nft delete table inet portcullis
nft delete table bridge portcullis
across_start="$(mktemp)"
in_svc app python3 -c '
import socket, time
worst, failed, end = 0.0, 0, time.time() + 4
while time.time() < end:
    started = time.time()
    s = socket.socket(); s.settimeout(5)
    try: s.connect(("198.51.100.3", 80))
    except OSError: failed += 1
    worst = max(worst, time.time() - started)
    s.close(); time.sleep(0.02)
print(f"failed={failed} slowest={worst * 1000:.0f}ms")' >"${across_start}" 2>&1 &
connecting=$!
sleep 0.5
start_portcullis
wait "${connecting}"
connections="$(cat "${across_start}")"
rm -f "${across_start}"
all_connected() {
  printf '%s\n' "${connections}"
  grep -q "failed=0 " <<<"${connections}"
}
check "a running container's connections wait for its rules after its tables were removed, and pass them" all_connected
blocked "unlisted address after its tables were removed" tcp app 198.51.100.5 80

# A container removed while Portcullis is stopped, and its address given to a new one:
# the new one doesn't get its connections when Portcullis starts again.
donor_ip="$(svc_ip donor net)"
wait_managed "${donor_ip}"
in_svc donor sh -c 'printf flow | socat -t2 -T2 - UDP:198.51.100.4:9000,sourceport=5557' >/dev/null
stop_portcullis
dc rm -sf donor >/dev/null 2>&1
heir="${PROJECT}-heir"
docker run -d --name "${heir}" --network "${PROJECT}_net" --ip "${donor_ip}" "${TESTER_IMAGE}" >/dev/null
start_portcullis
wait_managed "${donor_ip}"
heir_flow() {
  local output
  output="$(docker exec "${heir}" sh -c 'printf flow | socat -t3 -T3 - UDP:198.51.100.4:9000,sourceport=5557' 2>&1)"
  printf 'answer: %s\n' "${output}"
  [[ "${output}" != *198.51.100.4* ]]
}
check "unanswered: a connection of a container removed while Portcullis was stopped, from the next one with its address" heir_flow
flush_checks
docker rm -f "${heir}" >/dev/null
