#!/usr/bin/env bash
# Single-host lab: runs the real MME against a lab HSS (hyperion-sim hss), simulated
# eNodeBs/UEs and an SGW-C stub, captures the traffic and validates every
# packet with Wireshark's dissectors.
#   scripts/lab.sh e2e        full procedure suite (one MME, auto-detected IP)
#   scripts/lab.sh load       400 UEs attach/detach, concurrency 100
#   scripts/lab.sh reactivation    SGW-initiated IMS and last-PDN reactivation
#   scripts/lab.sh pool       two MMEs in one pool sharing an SGW (S10 TAU,
#                             identification, S1 handover with MME
#                             relocation) plus an AMF stub for EPS<->5GS
#                             interworking over N26
#   scripts/lab.sh pool-sgw   the same with a separate SGW behind MME B, so
#                             every move between the MMEs relocates the SGW
#   scripts/lab.sh ha         hot standby pair: replication, takeover after the
#                             active MME is killed, sessions kept
#   scripts/lab.sh ext        interfaces beyond the core procedures: SMS in
#                             MME over SGd, non-IP data over T6a, user plane
#                             CIoT, location services, S3 to an SGSN
set -euo pipefail
mode="${1:-e2e}"
# Web UI ports: LAB_WEB_PORT (default 18443) and the next six, for when 18443 is taken.
web=${LAB_WEB_PORT:-18443}
# The lab HSS (hyperion-sim hss) listens on LAB_HSS_ADDR:13868, off 127.0.0.1
# so a real HSS running on this machine does not clash with the lab.
hssaddr=${LAB_HSS_ADDR:-127.0.0.8}
cd "$(dirname "$0")/.."
lab="$(mktemp -d /tmp/hyperion-lab.XXXXXX)"
pids=()
cleanup() {
  kill ${cap_pid:-} 2>/dev/null || true
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
  echo "lab files: $lab"
}
trap cleanup EXIT
./bin/hyperion-sim gen-subscribers -n 400 -o "$lab/subscribers.json" >/dev/null
cat > "$lab/equipment.json" <<'JSON'
[{"imei": "35000000", "status": "blacklisted", "note": "lab: stolen handset model"},
 {"imei": "35111111", "status": "greylisted", "note": "lab: under observation"}]
JSON

# mme_config NAME CODE ADDR TACS ORIGIN_HOST WEB_PORT POOL_PEERS_JSON [SGW]
mme_config() {
  local name=$1 code=$2 addr=$3 tacs=$4 host=$5 web=$6 peers=$7 sgw=${8:-127.0.0.2} sgs=${SGS:-false}
  mkdir -p "$lab/$name"
  cat > "$lab/$name/config.json" <<JSON
{
  "mme": {"name": "$name", "group_id": 32769, "code": $code, "relative_capacity": 255, "max_ues": 100000, "drain_seconds": 0},
  "network": {"s1_addresses": ["$addr"], "s1_port": 36412, "s11_address": "$addr", "s11_port": 2123, "sctp_streams": 16},
  "operators": [{"name": "Hyperion", "mcc": "001", "mnc": "01", "tacs": [$tacs], "network_full_name": "Hyperion",
                 "network_short_name": "Hyperion", "ims_voice_over_ps": true, "dns": ["1.1.1.1"]}],
  "diameter": {"origin_host": "$host", "origin_realm": "auto", "watchdog_sec": 30, "request_timeout_ms": 3000,
               "peers": [{"name": "lab-hss", "address": "$hssaddr:13868", "transport": "tcp"}]},
  "gateways": {"sgw": [{"name": "sgw-stub", "address": "$sgw"}], "pgw": [{"name": "pgw-stub", "address": "127.0.0.3"}],
               "echo_interval_sec": 10, "t3_ms": 1000, "n3": 2, "restoration": "reattach"},
  "nas": {"integrity": ["EIA2", "EIA1", "EIA3"], "ciphering": ["EEA0", "EEA2", "EEA1", "EEA3"]},
  "eir": {"enabled": true, "on_error": "allow"},
  "pws": {"sbc_enabled": $sgs},
  "sgs": {"enabled": $sgs, "vlrs": [{"name": "vlr1.lab.hyperion", "address": "127.0.0.8", "lai": "001-01-0x0101"}]},
  "pool": {"peers": $peers, "transfer_guard_sec": 2},
  "web": {"listen": "127.0.0.1:$web", "tls": "self-signed", "admin_user": "admin", "metrics_public": true},
  "log": {"level": "info", "format": "text"},
  "state_dir": "$lab/$name/state"
}
JSON
}

start_mme() {
  ./bin/hyperion-mme run -config "$lab/$1/config.json" > "$lab/$1/mme.log" 2>&1 &
  pids+=($!)
}

if command -v dumpcap >/dev/null && command -v tshark >/dev/null; then
  # Only the lab's own addresses: other software on the host may use
  # loopback GTP-U or SCTP too.
  dumpcap -q -i lo -f "(sctp or udp port 2123 or udp port 2152 or tcp portrange 13868-13879) and net 127.0.0.0/23" \
    -w "$lab/lab.pcapng" >/dev/null 2>&1 &
  cap_pid=$!
  sleep 1
fi
# One HSS for every MME in the scenario, in its own process.
./bin/hyperion-sim hss -listen "$hssaddr:13868" -db "$lab/subscribers.json" -eir "$lab/equipment.json" > "$lab/hss.log" 2>&1 &
pids+=($!)
sleep 0.5
rc=0
case "$mode" in
  pool|pool-sgw)
    sgw_b=127.0.0.2
    sim_sgw2=()
    if [ "$mode" = pool-sgw ]; then
      sgw_b=127.0.0.7
      sim_sgw2=(-sgw2 127.0.0.7:2123)
    fi
    mme_config mme-a 1 127.0.0.4 '"1-100"' mme-a.lab.hyperion $web \
      '[{"name": "mme-b", "kind": "mme", "address": "127.0.0.5", "group_id": 32769, "codes": [2], "tacs": ["200-299"]},
        {"name": "amf-1", "kind": "amf", "address": "127.0.0.6", "amf_region_id": 202, "amf_set_id": 1009, "tacs": ["0xc8-0xff"]}]'
    mme_config mme-b 2 127.0.0.5 '"200-299"' mme-b.lab.hyperion $((web + 1)) \
      '[{"name": "mme-a", "kind": "mme", "address": "127.0.0.4", "group_id": 32769, "codes": [1], "tacs": ["1-100"]}]' "$sgw_b"
    start_mme mme-a
    sleep 1
    start_mme mme-b
    sleep 1.5
    ./bin/hyperion-sim pool -mme 127.0.0.4 -mme2 127.0.0.5 -sgw 127.0.0.2:2123 "${sim_sgw2[@]}" \
      -amf 127.0.0.6:2123 || rc=$?
    ;;
  ha)
    # The lab HSS runs in its own process, so killing the active MME does not
    # take the HSS with it.
    for node in a b; do
      mme_config "mme-$node" 1 127.0.0.4 '"1-100"' mme-ha.lab.hyperion $web '[]'
    done
    head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$lab/ha.secret"
    chmod 600 "$lab/ha.secret"
    for node in a b; do
      python3 - "$lab/mme-$node/config.json" "$node" "$lab/ha.secret" "$web" <<'PY'
import json, sys
path, node, secret, web = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
c = json.load(open(path))
me, peer = ("127.0.0.20:7900", "127.0.0.21:7900") if node == "a" else ("127.0.0.21:7900", "127.0.0.20:7900")
c["ha"] = {"enabled": True, "role": "primary" if node == "a" else "secondary", "listen": me, "peer": peer,
           "secret_file": secret, "heartbeat_ms": 200, "dead_after_ms": 1500}
c["web"]["listen"] = "127.0.0.1:%d" % (web if node == "a" else web + 1)
json.dump(c, open(path, "w"), indent=2)
PY
    done
    start_mme mme-a
    active_pid=$!
    sleep 1
    start_mme mme-b
    sleep 1
    ./bin/hyperion-sim ha -mme 127.0.0.4 -sgw 127.0.0.2:2123 -active-pid "$active_pid" \
      -standby-metrics https://127.0.0.1:$((web + 1))/metrics || rc=$?
    a=$(cat "$lab/mme-a/state/gtp-restart-counter" 2>/dev/null); b=$(cat "$lab/mme-b/state/gtp-restart-counter" 2>/dev/null)
    if [ -n "$a" ] && [ "$a" = "$b" ]; then
      echo "GTP restart counter kept across the takeover ($a): SGWs keep their sessions"
    else
      echo "GTP restart counter changed at takeover (active $a, new active $b)"; rc=1
    fi
    ;;
  ext)
    mme_config mme 1 127.0.0.4 '"1-100"' mme-x.lab.hyperion $web '[]'
    python3 - "$lab/mme/config.json" <<'PY'
import json, sys
path = sys.argv[1]
c = json.load(open(path))
c["diameter"]["peers"] += [
    {"name": "smsc", "address": "127.0.0.9:13875", "transport": "tcp", "applications": ["sgd"]},
    {"name": "scef", "address": "127.0.0.9:13876", "transport": "tcp", "applications": ["t6a"]},
    {"name": "gmlc", "address": "127.0.0.9:13877", "transport": "tcp", "applications": ["slg"]},
]
c["scef"] = {"enabled": True}
c["lcs"] = {"enabled": True, "esmlc": "127.0.0.10:9082", "gmlc_realm": "lab.hyperion", "emergency_reports": True,
            "cells": [{"cell": "001-01-enb:0x2001", "lat": 51.4545, "lon": -2.5879, "radius_m": 300}]}
c["operators"][0]["emergency"] = {"enabled": True, "apn": "sos", "pgw": "127.0.0.3"}
c["s3"] = {"enabled": True, "sgsns": [{"name": "sgsn-1", "address": "127.0.0.11", "rais": ["001-01-0x8001-*"]}]}
c["sms"] = {"mode": "sgd", "mme_number": "447700900001", "lai": "001-01-0x00fe", "cp_timer_sec": 2, "delivery_timeout_sec": 15}
json.dump(c, open(path, "w"), indent=2)
PY
    ./bin/hyperion-mme check-config -config "$lab/mme/config.json" >/dev/null
    start_mme mme
    sleep 1.5
    ./bin/hyperion-sim ext -mme 127.0.0.4 -sgw 127.0.0.2:2123 -smsc 127.0.0.9:13875 -scef 127.0.0.9:13876 \
      -gmlc 127.0.0.9:13877 -esmlc 127.0.0.10:9082 -sgsn 127.0.0.11:2123 || rc=$?
    ;;
  reactivation)
    mme_config mme 1 127.0.0.4 '"1"' mme.lab.hyperion "$web" '[]'
    python3 - "$lab/mme/config.json" <<'PY2'
import json, sys
path = sys.argv[1]
with open(path) as source:
    config = json.load(source)
config["gateways"]["confirm_pdn_reactivation"] = True
with open(path, "w") as target:
    json.dump(config, target)
PY2
    start_mme mme
    sleep 1.5
    ./bin/hyperion-sim reactivation -mme 127.0.0.4 -sgw 127.0.0.2:2123 || rc=$?
    ;;
  load|e2e)
    sim_addr=()
    if [ -n "${POD_IP:-}" ]; then sim_addr=(-mme "$POD_IP"); fi
    if [ "$mode" = e2e ]; then SGS=true; fi
    mme_config mme 1 auto '"1-100"' auto $web '[]'
    start_mme mme
    sleep 1.5
    if [ "$mode" = load ]; then
      ./bin/hyperion-sim load "${sim_addr[@]}" -sgw 127.0.0.2:2123 -n 400 -c 100 || rc=$?
    else
      ./bin/hyperion-sim e2e "${sim_addr[@]}" -sgw 127.0.0.2:2123 -vlr 127.0.0.8:29118 -n 20 || rc=$?
    fi
    ;;
  *) echo "unknown mode $mode" >&2; exit 2 ;;
esac
if [ -n "${cap_pid:-}" ]; then
  sleep 0.5
  kill -INT "$cap_pid"
  wait "$cap_pid" 2>/dev/null || true
  cap_pid=
  # Wireshark 4.2 decodes the container of an N26 Forward Relocation Request
  # towards a gNB as an E-UTRAN container although it holds the NGAP one
  # (TS 29.274 has no separate container type), so those frames are counted
  # separately instead of failing the run.
  # TCP resets from simulated Diameter peers that were not listening yet
  # when the MME first dialled are transport noise, not protocol errors.
  known='(gtpv2.message_type == 133 && gtpv2.target_type == 5) || (tcp.flags.reset == 1 && tcp.srcport >= 13869)'
  bad=$(tshark -r "$lab/lab.pcapng" -d tcp.port==13868,diameter -d tcp.port==13875,diameter -d tcp.port==13876,diameter \
        -d tcp.port==13877,diameter -o nas-eps.null_decipher:TRUE \
        -Y "(_ws.malformed || _ws.expert.severity >= warning) && !($known)" 2>/dev/null | wc -l)
  skipped=$(tshark -r "$lab/lab.pcapng" -Y "$known" 2>/dev/null | wc -l)
  total=$(tshark -r "$lab/lab.pcapng" 2>/dev/null | wc -l)
  echo "Wireshark validation: $total frames, $bad malformed or warning ($skipped known-benign frames not checked: N26 handover-to-5GS containers, simulator TCP resets)"
  [ "$bad" = 0 ] || rc=1
fi
if cat "$lab"/*/mme.log | grep -E "level=ERROR" | grep -v "gateway path down"; then
  rc=1
fi
exit $rc
