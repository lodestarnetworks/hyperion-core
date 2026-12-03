#!/usr/bin/env bash
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
mode=$1
peers=$2
lab=$3
if [[ $(ip -o link show | wc -l) != 1 ]] || ip route show default | grep -q .; then
  echo "A new isolated network namespace is required" >&2
  exit 1
fi
mount --make-rprivate /
mount -t tmpfs -o mode=0755 tmpfs /run
ip link set lo up
cd "$lab"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT
start() {
  local label=$1
  shift
  "$@" > "$lab/$label.stdout" 2>&1 &
  pids+=("$!")
}
await_line() {
  local file=$1 pattern=$2
  for ((i=0;i<100;i++)); do
    if [[ -e $file ]] && grep -qF "$pattern" "$file"; then return; fi
    sleep .1
  done
  echo "Timed out waiting for $pattern in $file" >&2
  exit 1
}
"$lab/bin/sim" gen-subscribers -n 1 -o "$lab/synthetic-hss.json" > /dev/null
if [[ $mode == location ]]; then
  for host in 1 2; do ip addr add "10.200.10.$host/32" dev lo; done
  python3 - "$here/location" "$lab" <<'PY'
from pathlib import Path
import json, secrets, sys
src, dest = map(Path, sys.argv[1:])
for filename in ["mme.json","esmlc.json","gmlc.json"]:
    config = json.loads((src/filename).read_text().replace("RUNDIR", str(dest)))
    if filename == "gmlc.json":
        config["clients"][0]["bearer_token"] = secrets.token_urlsafe(40)
    (dest/filename).write_text(json.dumps(config))
PY
  start esmlc "$peers/esmlc" -c "$lab/esmlc.json"
  start mme "$lab/bin/mme" run -config "$lab/mme.json"
  await_line "mme.stdout" "diameter peer open"
  start radio env NATIVE_GNSS_LAB=1 "$lab/bin/scenarios" -test.v -test.run '^TestNativeGMLCPositioning$' -test.timeout 50s
  radio=${pids[-1]}
  start gmlc "$peers/gmlc" -c "$lab/gmlc.json"
  await_line "ue-ready" "ready"
  await_line "gmlc-runtime.log" "diameter peer ready\" peer=hss"
  await_line "gmlc-runtime.log" "diameter peer ready\" peer=mme"
  python3 "$here/location/request.py"
  wait "$radio"
  grep -F 'Protected radio LPP exchange step' radio.stdout
  await_line "esmlc.log.json" '"outcome":"estimate_available"'
  exit 0
fi

for sub in 10 20 30 40 50 60 70 80; do
  for host in 1 2 3 4 5 6; do ip addr add "10.200.$sub.$host/32" dev lo; done
done
mkdir -p /run/admit
policy=${mode#gateway-}
if [[ $policy == open ]]; then
  echo '{"version":1,"mode":"hss"}' > /run/admit/policy.json
fi
for src in "$here/gateway/"*; do sed "s@RUNDIR@$lab@g" "$src" > "$lab/$(basename "$src")"; done
python3 - "$lab/synthetic-hss.json" <<'PY'
import json,sys
from pathlib import Path
path=Path(sys.argv[1])
subs=json.loads(path.read_text())
next(a for a in subs[0]["apns"] if a["name"]=="ims")["pdn_type"]="ipv4v6"
path.write_text(json.dumps(subs))
PY
for name in sgw-u pgw-u-internet pgw-u-ims pgw-c-internet pgw-c-ims sgw-c; do
  exe=${name%-internet}; exe=${exe%-ims}
  "$peers/$exe" -config "$lab/$name.yaml" -check-config > "$lab/$name.check" 2>&1
  start "$name" "$peers/$exe" -config "$lab/$name.yaml"
done
start mme "$lab/bin/mme" run -config "$lab/mme.json"
await_line "mme.stdout" "diameter peer open"
for ((i=0;i<70;i++)); do
  if curl --noproxy '*' -fsS http://127.0.0.1:18882/s11-drain/v1/sessions >/dev/null 2>&1; then break; fi
  sleep .1
done
# Allow the native PFCP associations and gateway echo to complete before attach.
sleep 1
env NATIVE_GATEWAY_LAB="$policy" "$lab/bin/scenarios" -test.v -test.run '^TestNativeGatewayPDNs$' -test.timeout 35s
