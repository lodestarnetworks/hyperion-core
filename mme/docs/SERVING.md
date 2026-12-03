# Running Hyperion MME with an existing serving core

The serving integration adds options for the established HSS, SMSC, GMLC,
E-SMLC, CBC, gateway and monitoring interfaces. Most are opt-in. Existing
lab configurations continue to use their original peer behavior.

## Mobility, Internet and IMS

Set `nas.ims_ipv6_policy_file` to the policy published by the core readiness
service. An eligible home subscriber needs a matching IMS subscription,
QCI 5, a matching UE address-family request and explicit IPv6 P-CSCF
discovery. The MME validates the file ownership and content at each new PDN
request. A withdrawn policy restores the IPv4-only selection for new IMS
requests. Active PDNs retain the eligibility recorded when they were
created. PAA validation and P-CSCF discovery apply to the family actually
allocated. Dedicated bearer creation and modification check this eligibility.

With `gateways.confirm_pdn_reactivation` enabled, the MME can page an idle
UE for network-triggered PDN reactivation. A secondary PDN is released
after a protected NAS acknowledgement on the correct bearer. Loss of the
last PDN uses reattach-required detach. The two cases are exercised by
`scripts/lab.sh reactivation`.

`gateways.recovery_counter_file` selects an existing persistent counter
for a cold, single-owner switch. Startup takes the same file lock as
VectorCore, validates the previous value, atomically increments the counter
and persists it before opening S11. A cold handoff requires fresh handset
registration. Live UE context import from VectorCore is unsupported.

## SMS and device identity

The serving profile requests SMS registration during an ordinary EPS attach,
sets the active HSS ULR flags and checks the registration result. The SMSC
service-centre address and the MME number for MT SMS are separate settings.
With `sms.direct_mt_replay`, a matched SMSC retransmission reuses its
previous answer and does not cause a second handset delivery. An absent
subscriber receives the serving peer’s expected 3GPP result.
The serving peer can use the top-level MSISDN encoding it expects. S13 can
send a 15-digit IMEI and apply operator-selected actions for white, grey,
black and unavailable EIR results. Network-name transmission can operate
with NITZ disabled.

## Location and public warnings

SLg can accept a connection from the configured GMLC on a dedicated
loopback address. It checks the remote IP, Diameter identity, realm and
SLg capability before accepting a location command. SLs supports a fixed
source address and the serving E-SMLC’s ECGI and LPP encodings. The
native qualification uses a simulated handset, artificial coordinates,
and copies of the actual GMLC and E-SMLC executables. The qualified
client requests immediate positioning without notification. Deferred
requests and notification/consent workflows need separate qualification.

SBc supports a dedicated local address and the configured CBC peers.
The serving Exercise profile validates PPID and target area, restricts
the separately authorized one-shot operator profile to its configured TAIs,
and disables direct web warning origination. CAP and operator authorization
are enforced at the CBC. The MME checks the constraints represented on its
SBc connection. Local SCTP fixtures exercise write, completion, cancellation
and failure/restart handling. Live warning transmission is outside the tests.

## Operations

The optional read-only loopback OAM listener serves
`/api/v1/oam/health`, `/api/v1/oam/version` and `/metrics` for the
existing NOC proxy and Prometheus. The separate authenticated HTTPS UI
retains administration. The serving readiness endpoint checks negotiated
peer capabilities and a recent answer to a solicited gateway echo.
Commission the daemon using the host-specific immutable service profile
and paired rollback package. The generic lab installer configures a
standalone service and does not implement the serving core’s admission
and single-owner startup checks.

Run `go test -race ./...` and `go vet ./...` on Linux. The
`scripts/native-qualification/run.sh` fixtures use isolated network
namespaces and separately supplied native peer binaries. The ordinary
simulator uses synthetic authentication material only.
