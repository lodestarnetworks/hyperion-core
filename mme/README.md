# Hyperion MME

Hyperion MME is a 4G/LTE **Mobility Management Entity** written in Go: a single static
binary with a built-in web UI that turns a Linux server, whether dedicated or a VPS, into an MME
appliance. It speaks S1AP to eNodeBs over kernel SCTP, NAS (EMM/ESM) with full EPS
security to UEs, Diameter S6a to HSSs and GTPv2-C S11 to SGW-Cs. It is built for the
**Lodestar Community Networks Federation (CNF)**: one MME serves many member operators,
each keeping its own PLMN, HSS, gateways and branding, with gateway backup between members.

[Compare Hyperion with VectorCore MME and Open5GS MME](COMPARISON.md) · [Serving-core integration](docs/SERVING.md)

## Interfaces

| Interface | What it does |
|---|---|
| S1-MME (S1AP over SCTP) | eNodeBs: attach, TAU, service request, paging (incl. eDRX), X2 and S1 handover (direct or indirect forwarding), E-RAB management, EN-DC (5G NSA) E-RAB modification and NR usage reports, overload control, SON configuration transfer, public warnings, UE context suspend/resume (user plane CIoT), LPPa transport |
| NAS | EMM/ESM with EEA0-3/EIA0-3, combined attach, CS fallback, SMS over NAS (via SGs or SMS in MME), PSM, eDRX, data over NAS (control plane CIoT), user plane CIoT, non-IP PDN connections, attach without PDN, LPP transport |
| S6a (Diameter) | HSS: authentication, update location, purge, cancel location |
| S11 (GTPv2-C) | SGW-C: sessions, bearers, downlink data notification, SGW relocation, indirect forwarding tunnels, secondary RAT usage |
| S11-U (GTP-U) | User data for NB-IoT/CIoT devices that send data over NAS |
| S10 (GTPv2-C) | Other MMEs of the pool: context transfer for TAU, identification for attach, S1 handover with MME relocation, SON relay |
| N26 (GTPv2-C) | A 5G core AMF: 4G to 5G and 5G to 4G mobility, idle and connected |
| SGs (SGsAP) | An MSC/VLR: combined attach, CS fallback calls, SMS over SGs |
| S13 (Diameter) | An EIR: blocks blacklisted handsets and flags greylisted ones |
| SBc (SBc-AP) | A cell broadcast centre: CMAS / EU-Alert and ETWS warnings; alerts can also be sent from the web UI |
| SGd (Diameter) | An SMS centre: SMS in MME without an MSC (MO and MT short messages, delivery reports, memory-full and absent-subscriber alerts via S6a) |
| T6a (Diameter) | An SCEF: non-IP data delivery for IoT devices (connection management, MO and MT data, paging, PSM-aware retry times) |
| SLg (Diameter) | A GMLC: location requests answered with a GAD location estimate; emergency call origination/release reports (EPC-LR) |
| SLs (LCS-AP over SCTP) | An E-SMLC: positioning sessions with LPPa (via the eNodeB) and LPP (via NAS) relayed by the MME; cell-ID fallback from a configured cell table |
| S3 (GTPv2-C) | 2G/3G S4-SGSNs: context and identification requests for UEs moving to GERAN/UTRAN (mapped P-TMSI, NAS token, CK'/IK'), suspend for CS fallback to GERAN |
| Hot standby | A second MME receives every UE context over an encrypted link and takes over the service address, keeping SGW sessions and UE security contexts |

* The daemon builds offline using the Go standard library. Selected protocol and recovery code is adapted from VectorCore. [Third-party notices](third_party/vectorcore/NOTICE)
* Configures itself: the MME's S1-MME/S11 address is the IP of the box it is installed on.
* The simulator exercises registration, bearers and mobility over Linux sockets. The testing section records the coverage and packet-capture exclusions.

## Build from source

On Linux, install Git, Make and Go 1.24 or newer. The runtime and SCTP tests need Linux kernel SCTP support. The race-enabled tests also need a C compiler.

```sh
git clone https://github.com/lodestarnetworks/hyperion-core.git
cd hyperion-core/mme
make build
make test
```

The daemon is `bin/hyperion-mme`. Run `bin/hyperion-mme version` to check the build. The separate `bin/hyperion-sim` executable supplies the test peers and simulated handsets.

## Install on a server

Build the archive for the target architecture. For an x86-64 server, run the following from `mme/`. Use `arm64` in place of `amd64` for an ARM64 server. The installer requires systemd and root access.

```sh
make dist ARCHES=amd64
(cd dist && sha256sum -c SHA256SUMS)
tar xzf dist/hyperion-mme-1.3.0-linux-amd64.tar.gz
cd hyperion-mme-1.3.0-linux-amd64
sudo ./install.sh
```

The installer:

1. enables kernel SCTP (installs `linux-modules-extra` / `kernel-modules-extra` if needed,
   lifts RHEL's SCTP blacklist, loads it at boot),
2. creates the `hyperion-mme` system user, `/etc/hyperion-mme` and `/var/lib/hyperion-mme`,
3. generates a configuration for this host,
4. applies socket-buffer tuning (`/etc/sysctl.d/90-hyperion-mme.conf`),
5. installs a hardened systemd unit and starts the service,
6. opens 36412/sctp, 2123/udp and 8443/tcp in firewalld or ufw when one is active.

It prints the detected MME IP and the web UI URL (`https://<ip>:8443/`). Sign in as
`admin` with the password `admin`; the MME then asks you to choose your own password and
allows nothing else until you have. The chosen password is kept (hashed) in
`/var/lib/hyperion-mme/admin-password`, not in the configuration file. To reset a forgotten
password, delete that file and restart the MME.
Upgrades re-run `install.sh` (the binary is replaced atomically, config is kept).
`uninstall.sh [--purge]` removes it. For cloud-init, set the HTTPS URL of your hosted archive and its SHA-256 from `dist/SHA256SUMS` in `deploy/cloud-init/user-data.yaml` before first boot.

> Some VPS kernels (notably OpenVZ/LXC containers) do not provide SCTP. Use a KVM VPS
> or a dedicated server.

### Automatic addressing

`network.s1_addresses: ["auto"]` and `network.s11_address: "auto"` resolve, in order, to:
the IPv4 address of `network.interface` (if set) → `POD_IP` (Kubernetes) → the kernel's
preferred source address for the default route → the first global unicast address.
`hyperion-mme detect-ip` shows the result. Listing several S1 addresses enables SCTP
multi-homing.

Outgoing Diameter connections use the kernel's choice of source address unless
`diameter.source_address` is set: `"s11"` binds them to the S11 address, or give an IP
address. Bind them when the MME shares a host with other Diameter clients, so that the
HSS sees this MME's own address.

## Web UI

* **Dashboard:** eNodeBs, UEs connected and idle, PDN sessions and bearers with
  sparklines, MME identity, gateway and HSS health, procedure counters, live events, pool
  peers (S10/N26) and SGs associations. A banner appears when errors were logged in the
  last hour.
* **eNodeBs** and **UEs:** search by IMSI, MSISDN, IP or GUTI; per-UE PDNs, bearers, TEIDs
  and security; actions: page, release, detach, detach with re-attach, purge.
* **Public alerts:** send an EU-Alert/CMAS or ETWS warning to all or chosen tracking
  areas, see which eNodeBs confirmed it, stop it.
* **Configuration:** a form editor for every section plus raw JSON, validated before save.
* **Logs:** problems first. Warnings and errors are grouped by message, with how often they
  happened in the last hour, what they affect (eNodeB, gateway, peer or subscriber), what
  they mean and what to check. Failed and rejected procedures are grouped by cause in plain
  English (for example "#15 No suitable cells in tracking area", marked as usually normal).
  Below that is the full live log with level buttons, search, pause, per-line details and
  download. Warnings and errors are kept apart from info logging so a busy network does not
  push them out. The menu shows the number of errors in the last hour.
* **System:** interfaces, restart, password, log level, configuration import and export.

Security: PBKDF2-SHA256 password hashing, HttpOnly SameSite=Strict session cookies, a
CSRF header on every state-changing call, login throttling, a strict CSP, and TLS by default with a
self-signed certificate covering the host IP (or your own via `web.tls: files`).

## Federation (CNF) features

* **Multiple operators on one MME.** Each `operators[]` entry is a member PLMN with its
  own TACs, IMSI prefixes, HSS realm/host, network names (EMM INFORMATION), DNS/P-CSCF
  fallbacks, emergency numbers, IMS voice support flag and equivalent PLMNs. All member
  PLMNs are advertised in S1 SETUP (served GUMMEIs). A UE is sent the network name of the
  PLMN it is registered through (its serving network), so a member's SIM roaming onto
  another member's cells sees that member's name; the name is sent again after a tracking
  area update into a differently named PLMN. A name stored on the SIM usually takes
  priority on the handset.
* **Per-member HSS routing.** S6a requests carry the member's realm
  (`epc.mncXXX.mccYYY.3gppnetwork.org` by default); peers can be bound to a realm or act
  as a default route (DRA). Peers have watchdog, reconnection and failover.
* **Gateway pools with backup.** SGW-C/PGW-C entries have priority, weight, TAC scope
  (regional or local breakout), APN scope, an operator allow-list and a `backup` flag.
  GTP Echo path supervision marks gateways up or down, and new sessions go to the next healthy
  gateway. When a gateway fails or restarts (Recovery change), the affected UEs are detached
  with "re-attach required" so they come back through a healthy gateway (TS 23.007).
* **MME pooling.** MMEGI/MMEC/relative capacity per MME. On shutdown the MME advertises
  capacity 0 (MME CONFIGURATION UPDATE) for `mme.drain_seconds` so eNodeBs steer new UEs
  to other pool members.

Example member entry:

```json
{ "name": "Peak Community Mobile", "mcc": "001", "mnc": "02", "tacs": ["200-299"],
  "network_full_name": "Peak Community Mobile", "network_short_name": "Peak",
  "hss_realm": "epc.mnc002.mcc001.3gppnetwork.org", "equivalent_plmns": ["001-01"],
  "ims_voice_over_ps": true, "dns": ["10.45.0.1"], "pcscf": ["10.45.0.10"] }
```

## SMS in MME, IoT and location services

* **SMS without an MSC.** `"sms": {"mode": "sgd"}` makes the MME terminate the SMS
  control protocol itself and relay short messages to an SMS centre over Diameter SGd
  (TS 23.272 annex C). Combined attaches are accepted as "SMS only"; mobile terminated
  messages page idle UEs; a full memory or an absent UE is reported to the SMS centre and
  the HSS is alerted (S6a NOTIFY) when the UE can receive again. Give the SMS centre a
  Diameter peer with `"applications": ["sgd"]`; `mme_number` is registered at the HSS.
* **Non-IP data via an SCEF.** APNs whose subscription selects SCEF-based delivery get a
  T6a connection instead of an SGW session (`"scef": {"enabled": true}` and a peer with
  `["t6a"]`).
* **User plane CIoT.** eNodeBs may suspend instead of releasing a CIoT UE; a resume
  restores the bearers with one Modify Bearer (`ciot.user_plane`).
* **Location services.** `"lcs": {"enabled": true, "esmlc": "10.0.0.5", "gmlc_realm": ...,
  "cells": [{"cell": "001-01-enb:0x00101", "lat": 51.4769, "lon": -0.0005, "radius_m": 300}]}`:
  GMLC requests are positioned by the E-SMLC, or from the cell table without one.
  `emergency_reports` sends emergency call reports to the GMLC.

## Hot standby

The active MME asynchronously sends registered UE contexts to a standby over an encrypted link. The standby can restore replicated UEs as idle, reuse the active MME’s GTP restart counter and allow the UEs to resume. The lab tested the loss of the active process with two simulated UEs. The live 1.3.0 deployment used cold recovery.

For promotion after losing an established link, the standby probes the service address over S11. The node runs an optional takeover hook to claim the address. Hook failures are logged and startup can continue, so deployments that require exclusive ownership during a network partition need independent fencing. [HA implementation](internal/mme/ha.go)

```json
"ha": {"enabled": true, "role": "primary", "listen": "10.0.0.11:7900", "peer": "10.0.0.12:7900",
       "secret_file": "/etc/hyperion-mme/ha.secret", "heartbeat_ms": 200, "dead_after_ms": 1500,
       "takeover_hook": "ip addr add 192.0.2.10/32 dev eth0 && arping -U -c 3 -I eth0 192.0.2.10"}
```

## Kubernetes (cloud-native deployment)

`deploy/helm/hyperion-mme` deploys the MME as a non-root, read-only-root-filesystem pod
with liveness `/healthz`, readiness `/readyz` (MME listeners up **and** an S6a peer open),
Prometheus `/metrics` (optional ServiceMonitor), a ConfigMap-rendered `config.json`, the
admin password hash from a Secret, a PVC for the GTP restart counter, and optional Multus
for a routable S1-MME/S11 interface (`multus.interface`, used for auto-addressing).
Nodes must have kernel SCTP loaded. Build the image with the included `Dockerfile`, publish it to your registry and set `image.repository` and `image.tag` in the chart. Cluster deployment still needs qualification.

## Observability

Prometheus metrics include `hyperion_mme_procedures_total{procedure,result}`,
`hyperion_mme_rejects_total{procedure,cause}`, `hyperion_mme_s1ap_messages_total`,
`hyperion_mme_nas_messages_total`, `hyperion_mme_s11_messages_total`,
`hyperion_mme_s6a_latency_seconds` and `hyperion_mme_s11_latency_seconds` histograms,
gauges for eNodeBs, UEs per EMM/ECM state, PDN sessions, bearers and per-gateway path
state, plus process metrics. Logs are structured (JSON by default) on stdout/journald.

## Testing

```bash
make test        # unit tests incl. 3GPP/RFC test vectors, Diameter over TCP, SCTP, GTP
make e2e         # real MME + lab HSS + simulated eNodeBs/UEs + SGW stub + MSC/VLR stub
                 # + cell broadcast centre, validated with Wireshark if dumpcap/tshark exist
make pool        # two MMEs in a pool plus an AMF stub, with and without SGW relocation
scripts/lab.sh ext  # SGd, user plane CIoT, T6a, SLg/SLs/LPPa and S3 against simulated peers
scripts/lab.sh ha   # hot standby pair: kill the active MME, check the takeover
make load        # 400 UEs attach + detach, concurrency 100
make lab         # all of the above
LAB_WEB_PORT=28443 make lab   # if 18443-18449 are taken (the lab's web UIs use seven ports)
LAB_HSS_ADDR=127.0.0.9 make lab  # the lab's HSS listens on 127.0.0.8:13868 unless told otherwise
```

The simulator (`hyperion-sim`) has a MILENAGE USIM and verifies the MME's cryptography
end to end (NAS MACs, K_eNB, {NH, NCC}). The e2e suite covers: S1 setup, attach with AKA,
security mode, ESM information, update location, create session, initial context setup and
modify bearer; S1 release; downlink data, paging and service request; a second (IMS) PDN;
QCI-1 dedicated bearer activation and deactivation; X2 handover (path switch);
intra-MME S1 handover with status transfer; S1 handover with indirect forwarding; SON
configuration transfer; idle-mode TAU; UE-initiated detach; re-attach; EN-DC (NR
security capabilities, E-RAB modification to the gNB, secondary RAT usage reporting, NR
restriction); EIR blacklist and greylist; combined attach, MO and MT SMS, MT CS fallback
for connected and idle UEs, MO CS fallback, combined detach (SGs); EU-Alert via SBc-AP to
the eNodeB and stop; CIoT attach with PSM and eDRX, data over NAS both ways, control plane
service request from idle, eDRX paging, attach without PDN, downlink data refused in PSM;
parallel UEs (40 steps).

The pool suite (26 checks per scenario) runs MME A and MME B as separate processes: idle-mode TAU
between them (context transfer, cancel location to the old MME), S1 handover with MME
relocation, attach with the other MME's GUTI (identification), SON relay across the pool,
and against an AMF stub: TAU and handover from 5GS to EPS (SGW selected), and context
transfer and handover from EPS to 5GS (SGW released). `pool-sgw` repeats it with a separate
SGW behind MME B so every move relocates the SGW.

The extended suite (38 steps) adds an SMS centre, an SCEF, a GMLC, an E-SMLC and an
S4-SGSN: MO SMS with submit report and rejection, MT SMS to connected and idle UEs,
memory full and memory available, absent and unknown subscribers; UE context suspend,
paging and resume, resume failure; non-IP attach with T6a connection, MO and MT data
(including paging) and release; location by the E-SMLC with an LPPa E-CID measurement
through the eNodeB, cell-ID fallback, location of an idle UE, emergency call reports;
SGSN identification and context transfer with mapped P-TMSI and NAS token, forged token
rejection, suspend and resume for CS fallback. The hot standby suite (7 steps) kills the
active MME and checks that idle and connected UEs resume on the standby with the same
SGW sessions and that the GTP restart counter is unchanged.

In the 1.3.0 release check, the seven isolated lab scenarios passed 139 procedure checks plus 400 simulated attach/detach cycles at concurrency 100. The captures contained 16,194 frames. Wireshark reported zero unexpected warnings or malformed frames after the script applied its eight documented frame exclusions. This single-machine run measures the simulator workload. Live radio capacity and comparative throughput require separate measurements.

## Architecture

```
cmd/hyperion-mme     daemon, CLI (run, init-config, check-config, detect-ip, hash-password)
cmd/hyperion-sim     eNodeB/UE simulator, SGW-C stub and lab HSS (hss, e2e, load, hold)
internal/aper        ASN.1 PER (aligned) codec
internal/s1ap        S1AP PDUs and IEs (TS 36.413)
internal/nas         EMM/ESM codec, IEs, NAS security (TS 24.301)
internal/sec         SNOW 3G, ZUC, AES (EEA1-3/EIA1-3), KDF, MILENAGE
internal/sctp        kernel SCTP with streams/PPID on the Go poller
internal/diameter    Diameter base + S6a client/server, realm routing
internal/hss         lab HSS and EIR for the simulator (not part of the MME)
internal/gtpv2       GTPv2-C codec (S11, S10, N26), T3/N3 transport, path management
internal/gtpu        GTP-U endpoint for S11-U (control plane CIoT data)
internal/sgsap       SGsAP codec and SCTP association to MSC/VLRs (TS 29.118)
internal/pws         public warning content: CMAS/ETWS identifiers, CBS pages (TS 23.041)
internal/mme         MME core: eNB handling, per-UE actors, EMM, ESM, mobility, S10/N26,
                     SGs, S13, PWS/SBc, CIoT, EN-DC, overload, SMS in MME, T6a, LCS,
                     S3, hot standby
internal/sms         SMS control and relay protocols (CP/RP, TS 24.011)
internal/lcsap       LCS-AP (TS 29.171), LPPa framing (TS 36.455), GAD shapes (TS 23.032)
internal/ha          encrypted replication link for hot standby
internal/config      configuration, validation, host IP detection
internal/web         REST API, auth, embedded UI, metrics, probes
```

Each UE context is an actor: its events (NAS, S1AP, S11, S6a, timers) are processed in
order by a goroutine that exists only while there is work, so idle UEs cost memory only.
Procedures are written as straight-line code that waits for the next relevant event.
Unrelated events are handled in the background or deferred, and conflicting ones (a new
attach, a release, a detach) abort the running procedure cleanly.

## Standards

See [docs/COMPLIANCE.md](docs/COMPLIANCE.md) for the per-specification matrix, including
what is verified and how, and what is not implemented yet.

## Status and roadmap

On 3 December 2026, a Linux amd64 rebuild using Go 1.27.4 matched the daemon serving on Lodestar’s LTE core. The MME journal recorded a completed attach. The deployment used one operator with cold recovery. The pool, AMF, MSC/VLR and standby scenarios in the lab use simulated peers. [Deployment and comparison evidence](COMPARISON.md)

To reproduce the deployed daemon from the `mme/` directory using the same toolchain and release metadata:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -buildvcs=false -trimpath \
  -ldflags='-s -w -X main.version=1.3.0 -X main.commit=hyperion' \
  -o hyperion-mme-1.3.0 ./cmd/hyperion-mme
sha256sum hyperion-mme-1.3.0
```

Expected SHA-256: `30214d7218082a43969741f812a9b5d059104eed32cf55754a0c643f19947f74`.

Not implemented yet: inter-RAT PS handover with UTRAN/GERAN and TAU into E-UTRAN from an
SGSN (S3 is implemented with this MME as the old node only), Gn/Gp to Gn-SGSNs, ISR,
LCS-AP connectionless procedures (OTDOA cell data via non-UE-associated LPPa), location
estimates other than points with an uncertainty circle, and T6a/S6t monitoring events.

## Licence

Copyright 2026 Lodestar Networks for its contributions. The MME is available under the Apache License, Version 2.0. [Licence](LICENSE) · [VectorCore attributions](third_party/vectorcore/NOTICE)
