# A container restarted a moment after it stopped usually gets a network namespace with the
# inode of its previous one (the kernel hands out the lowest free inode number), while the
# kernel may have given the previous namespace's ID to another namespace meanwhile, and
# the new one another ID. The rules must find the restarted container's port by its new
# namespace's ID: otherwise everything it sends comes from a source they don't know, and
# is held, then denied.

app_id="$(dc ps -q app)"
app_ip="$(svc_ip app net)"
wait_managed "${app_ip}" "$(svc_ip peer net)"
SPARE="${PROJECT}-spare"

app_namespace() { readlink "/proc/$(docker inspect -f '{{.State.Pid}}' "${app_id}")/ns/net"; }
# The ID of the app's namespace, as its bridge port's peer.
app_namespace_id() {
  local index
  index="$(docker exec "${app_id}" cat /sys/class/net/eth0/iflink)"
  ip -d -o link | awk -v port="${index}:" '$1 == port' | grep -oE 'link-netnsid [0-9]+' | cut -d' ' -f2
}
namespace_id_taken() { ip netns list-id | grep -Eq "^nsid $1( |$)"; }

exercised=0
for round in 1 2 3; do
  namespace="$(app_namespace)"
  id="$(app_namespace_id)"
  ip netns del "${SPARE}" 2>/dev/null
  ip netns add "${SPARE}"
  docker stop -t 1 "${app_id}" >/dev/null
  # The previous namespace is gone once the kernel has taken its ID back.
  deadline=$((SECONDS + 10))
  while namespace_id_taken "${id}" && ((SECONDS < deadline)); do sleep 0.1; done
  # Another namespace gets the previous one's ID.
  ip netns set "${SPARE}" "${id}"
  docker start "${app_id}" >/dev/null
  wait_managed "${app_ip}"
  if [[ "$(app_namespace)" == "${namespace}" && "$(app_namespace_id)" != "${id}" ]]; then
    exercised=$((exercised + 1))
  fi
  allowed "restarted (${round}): its answers are its own" ping_probe peer "${app_ip}"
  flush_checks
done
ip netns del "${SPARE}" 2>/dev/null
check "a restart gave the new namespace the previous one's inode and another ID (${exercised} of 3)" test "${exercised}" -gt 0
