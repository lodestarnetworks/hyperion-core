// Package config holds the Hyperion MME configuration: JSON on disk
// (/etc/hyperion-mme/config.json by default), environment overrides for
// containers, validation, and automatic discovery of the host IP address so
// the MME binds S1-MME and S11 to the box it is installed on.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"lodestarnetworks.co.uk/mme/internal/ident"
	"lodestarnetworks.co.uk/mme/internal/nas"
)

// Auto is the placeholder that selects the auto-detected host address.
const Auto = "auto"

// Config is the complete MME configuration.
type Config struct {
	MME       MME        `json:"mme"`
	Network   Network    `json:"network"`
	Operators []Operator `json:"operators"`
	Diameter  Diameter   `json:"diameter"`
	Gateways  Gateways   `json:"gateways"`
	NAS       NAS        `json:"nas"`
	Pool      Pool       `json:"pool"`
	EIR       EIR        `json:"eir"`
	SGs       SGs        `json:"sgs"`
	PWS       PWS        `json:"pws"`
	CIoT      CIoT       `json:"ciot"`
	SMS       SMS        `json:"sms"`
	SCEF      SCEF       `json:"scef"`
	LCS       LCS        `json:"lcs"`
	S3        S3         `json:"s3"`
	HA        HA         `json:"ha"`
	Admission Admission  `json:"admission"`
	Web       Web        `json:"web"`
	Log       Log        `json:"log"`
	StateDir  string     `json:"state_dir"`
}

// MME identity and capacity.
type MME struct {
	Name             string `json:"name"`
	GroupID          uint16 `json:"group_id"`
	Code             uint8  `json:"code"`
	RelativeCapacity uint8  `json:"relative_capacity"`
	MaxUEs           int    `json:"max_ues"`
	MaxAttachRate    int    `json:"max_attach_rate"` // attaches per second; 0 = unlimited
	DrainSeconds     int    `json:"drain_seconds"`
}

// Network addressing. "auto" selects the address of the host's default
// route (or of Interface when set).
type Network struct {
	S1Addresses   []string `json:"s1_addresses"`
	S1Port        int      `json:"s1_port"`
	S11Address    string   `json:"s11_address"`
	S11Port       int      `json:"s11_port"`
	Interface     string   `json:"interface"`
	SCTPStreams   uint16   `json:"sctp_streams"`
	SCTPRTOMinMs  uint32   `json:"sctp_rto_min_ms"`
	SCTPRTOMaxMs  uint32   `json:"sctp_rto_max_ms"`
	SCTPRTOInitMs uint32   `json:"sctp_rto_initial_ms"`
}

// Emergency bearer services for an operator.
type Emergency struct {
	Enabled              bool   `json:"enabled"`
	APN                  string `json:"apn"`
	PGW                  string `json:"pgw"`
	AllowUnauthenticated bool   `json:"allow_unauthenticated"`
}

// Operator is one served PLMN - a Community Networks Federation member keeps
// its own PLMN identity, HSS realm, gateways and branding on the shared MME.
type Operator struct {
	Name             string                `json:"name"`
	MCC              string                `json:"mcc"`
	MNC              string                `json:"mnc"`
	TACs             []string              `json:"tacs"`
	FullName         string                `json:"network_full_name"`
	ShortName        string                `json:"network_short_name"`
	HSSRealm         string                `json:"hss_realm"`
	HSSHost          string                `json:"hss_host"`
	IMSIPrefixes     []string              `json:"imsi_prefixes"`
	EquivalentPLMNs  []string              `json:"equivalent_plmns"`
	IMSVoPS          bool                  `json:"ims_voice_over_ps"`
	DNS              []string              `json:"dns"`
	PCSCF            []string              `json:"pcscf"`
	EmergencyNumbers []nas.EmergencyNumber `json:"emergency_numbers"`
	Emergency        Emergency             `json:"emergency"`
	AMBRCapDL        uint64                `json:"ue_ambr_cap_dl"`
	AMBRCapUL        uint64                `json:"ue_ambr_cap_ul"`
}

// PLMN returns the operator's PLMN identity.
func (o *Operator) PLMN() ident.PLMN {
	p, _ := ident.NewPLMN(o.MCC, o.MNC)
	return p
}

// Realm returns the HSS realm for the operator.
func (o *Operator) Realm() string {
	if o.HSSRealm != "" {
		return o.HSSRealm
	}
	return o.PLMN().Realm()
}

// Prefixes returns the IMSI prefixes owned by the operator.
func (o *Operator) Prefixes() []string {
	if len(o.IMSIPrefixes) > 0 {
		return o.IMSIPrefixes
	}
	return []string{o.MCC + o.MNC}
}

// ServesTAC reports whether the operator's tracking area list includes tac.
func (o *Operator) ServesTAC(tac uint16) bool { return InRanges(o.TACs, tac) }

// Gateway is an SGW-C or PGW-C reachable over S11 / S5-C.
type Gateway struct {
	Name      string   `json:"name"`
	Address   string   `json:"address"`
	Priority  int      `json:"priority"`
	Weight    int      `json:"weight"`
	TACs      []string `json:"tacs"`
	APNs      []string `json:"apns"`
	Operators []string `json:"operators"`
	Backup    bool     `json:"backup"`
}

// IP returns the gateway address.
func (g *Gateway) IP() net.IP { return net.ParseIP(g.Address) }

// Gateways configures SGW/PGW selection, path management and restoration.
type Gateways struct {
	ConfirmPDNReactivation bool      `json:"confirm_pdn_reactivation,omitempty"`
	RecoveryCounterFile    string    `json:"recovery_counter_file,omitempty"` // Existing single-owner cold restart counter.
	SGW                    []Gateway `json:"sgw"`
	PGW                    []Gateway `json:"pgw"`
	EchoIntervalSec        int       `json:"echo_interval_sec"`
	T3Ms                   int       `json:"t3_ms"`
	N3                     int       `json:"n3"`
	APNWithOperatorID      bool      `json:"apn_with_operator_id"`
	UseSubscribedPGW       bool      `json:"use_subscribed_pgw"`
	Restoration            string    `json:"restoration"`
}

// DiameterPeer is an HSS or DRA connection.
type DiameterPeer struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	Transport string `json:"transport"`
	Realm     string `json:"realm"`
	Host      string `json:"host"`
	// Applications served by the peer: s6a, s13, sgd, t6a, slg. Empty means
	// s6a and s13 (an HSS, EIR or DRA).
	Applications []string `json:"applications"`
}

// DiameterApps are the application names accepted in peer configuration.
var DiameterApps = map[string]uint32{"s6a": 16777251, "s13": 16777252, "sgd": 16777313, "t6a": 16777346, "slg": 16777255}

// Diameter configures S6a.
type Diameter struct {
	ULRFlags         *uint32        `json:"ulr_flags,omitempty"` // optional configured base ULR flags before SMS registration indicators
	OriginHost       string         `json:"origin_host"`
	OriginRealm      string         `json:"origin_realm"`
	Peers            []DiameterPeer `json:"peers"`
	WatchdogSec      int            `json:"watchdog_sec"`
	RequestTimeoutMs int            `json:"request_timeout_ms"`
	// SourceAddress binds outgoing Diameter connections: "" lets the kernel
	// choose, "s11" uses the MME's S11 address, or an IP address. Bind it
	// when the MME shares a host with other Diameter clients, so that
	// peers see this MME's own address.
	SourceAddress string `json:"source_address,omitempty"`
}

// NAS configures EMM/ESM behaviour and timers.
type NAS struct {
	IMSIPv6PolicyFile        string   `json:"ims_ipv6_policy_file,omitempty"`
	Integrity                []string `json:"integrity"`
	Ciphering                []string `json:"ciphering"`
	T3412Min                 int      `json:"t3412_min"`
	T3402Min                 int      `json:"t3402_min"`
	T3450Sec                 int      `json:"t3450_sec"`
	T3460Sec                 int      `json:"t3460_sec"`
	T3470Sec                 int      `json:"t3470_sec"`
	T3422Sec                 int      `json:"t3422_sec"`
	T3485Sec                 int      `json:"t3485_sec"`
	T3489Sec                 int      `json:"t3489_sec"`
	T3413Sec                 int      `json:"t3413_sec"`
	PagingRetries            int      `json:"paging_retries"`
	ImplicitDetachMin        int      `json:"implicit_detach_min"`
	DeregisteredRetentionMin int      `json:"deregistered_retention_min"`
	AlwaysAuthenticate       bool     `json:"always_authenticate"`
	RequestIMEISV            bool     `json:"request_imeisv"`
	PurgeOnDetach            bool     `json:"purge_on_detach"`
	EMMInformation           bool     `json:"emm_information"`
	EMMInformationAfterTAU   bool     `json:"emm_information_after_tau"`
	NITZEnabled              bool     `json:"nitz_enabled"` // include local time zone, UTC and daylight-saving IEs in EMM INFORMATION
	GUTIReallocOnTAU         bool     `json:"guti_realloc_on_tau"`
	CombinedAttachCause      int      `json:"combined_attach_cause"`
	TAIListSize              int      `json:"tai_list_size"`
	T3346MinMin              int      `json:"t3346_min"` // congestion back-off range in minutes
	T3346MaxMin              int      `json:"t3346_max"`
}

// PoolPeer is another MME (S10) or a 5G core AMF (N26) that UEs can move
// to or arrive from. Peers are found by the GUTI a UE presents (old
// MME/AMF) and by the target tracking area of a handover.
type PoolPeer struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`          // "mme" (S10) or "amf" (N26)
	Address   string   `json:"address"`       // GTP-C address, optionally "ip:port"
	PLMNs     []string `json:"plmns"`         // "MCC-MNC"; empty matches any served PLMN
	GroupID   uint16   `json:"group_id"`      // MMEGI of an MME peer
	Codes     []int    `json:"codes"`         // MMECs of an MME peer
	AMFRegion uint8    `json:"amf_region_id"` // AMF peers: mapped into MMEGI/MMEC (TS 23.003 2.8.2.2)
	AMFSet    uint16   `json:"amf_set_id"`
	TACs      []string `json:"tacs"` // tracking areas (5GS TACs for AMFs) used to pick handover targets
}

// Pool configures MME pooling (S10) and EPS-5GS interworking (N26).
type Pool struct {
	Peers            []PoolPeer `json:"peers"`
	DNSDiscovery     bool       `json:"dns_discovery"`      // resolve unknown peers via 3gppnetwork.org names
	TransferGuardSec int        `json:"transfer_guard_sec"` // how long a handed-over context is kept
	N26              bool       `json:"n26"`                // N26 interworking with a 5G core is deployed
}

// GTPAddr returns the peer's GTP-C address with the default port 2123.
func (p *PoolPeer) GTPAddr() (*net.UDPAddr, error) {
	host, port := p.Address, "2123"
	if h, pt, err := net.SplitHostPort(p.Address); err == nil {
		host, port = h, pt
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("invalid address %q", p.Address)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return nil, fmt.Errorf("invalid port in %q", p.Address)
	}
	return &net.UDPAddr{IP: ip, Port: n}, nil
}

// IsAMF reports whether the peer is a 5G core AMF reached over N26.
func (p *PoolPeer) IsAMF() bool { return strings.EqualFold(p.Kind, "amf") }

// InRanges32 is InRanges for 24-bit 5GS tracking area codes.
func InRanges32(ranges []string, v uint32) bool {
	if len(ranges) == 0 {
		return true
	}
	for _, r := range ranges {
		r = strings.TrimSpace(r)
		if r == "*" {
			return true
		}
		lo, hi, err := ParseRange32(r)
		if err == nil && v >= lo && v <= hi {
			return true
		}
	}
	return false
}

// ParseRange32 parses "N", "0xN" or "A-B" with 32-bit values.
func ParseRange32(r string) (lo, hi uint32, err error) {
	parse := func(s string) (uint32, error) {
		v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 32)
		return uint32(v), err
	}
	if i := strings.Index(r, "-"); i > 0 {
		if lo, err = parse(r[:i]); err != nil {
			return
		}
		if hi, err = parse(r[i+1:]); err != nil {
			return
		}
		if hi < lo {
			err = fmt.Errorf("bad range %q", r)
		}
		return
	}
	lo, err = parse(r)
	return lo, lo, err
}

// SMS selects how short messages reach UEs: over SGs through an MSC/VLR,
// or SMS in MME with an SMS centre over Diameter SGd (TS 23.272 annex C).
type SMS struct {
	DirectMTReplay                bool   `json:"direct_mt_replay,omitempty"`        // direct SMSC transaction replay and absent-user result profile
	TopLevelMSISDN                bool   `json:"top_level_msisdn"`                  // SMSC expects length, TON/NPI and digits at message level
	AlertServiceCentreOnReachable bool   `json:"alert_service_centre_on_reachable"` // deployed SMSC's optional SGd ALR extension after an absent response
	SubscribeEPSOnlyAttach        bool   `json:"subscribe_eps_only_attach"`         // register ordinary EPS attaches for SMS upon HSS confirmation
	ServiceCentreAddress          string `json:"service_centre_address,omitempty"`  // configured E.164 digits for the SGd MO SC-Address; empty uses the UE RP destination
	Mode                          string `json:"mode"`                              // "sgs" (default), "sgd" or "off"
	SMSCRealm                     string `json:"smsc_realm"`                        // SGd Destination-Realm; empty: diameter.origin_realm
	SMSCHost                      string `json:"smsc_host"`                         // SGd Destination-Host (the SMS centre's Diameter identity)
	MMENumber                     string `json:"mme_number"`                        // MME-Number-for-MT-SMS sent to the HSS (E.164 digits)
	RequireHSSRegistration        bool   `json:"require_hss_registration"`          // offer SMS only when the HSS confirms the MME registration
	LAI                           string `json:"lai"`                               // non-broadcast LAI for combined accepts, "MCC-MNC-LAC"
	CPTimerSec                    int    `json:"cp_timer_sec"`                      // TC1M CP-DATA retransmission timer
	DeliveryTimeoutSec            int    `json:"delivery_timeout_sec"`              // limit for one mobile terminated delivery
}

// SGd reports whether SMS in MME is selected.
func (s SMS) SGd() bool { return strings.EqualFold(s.Mode, "sgd") }

// SCEF configures non-IP data delivery through a Service Capability
// Exposure Function over Diameter T6a (TS 23.682, TS 29.128).
type SCEF struct {
	Enabled bool   `json:"enabled"`
	Realm   string `json:"realm"` // used when the subscription names no SCEF-Realm
	Host    string `json:"host"`  // used when the subscription names no SCEF-ID
}

// CellLocation places a cell for cell-ID based positioning.
type CellLocation struct {
	Cell      string  `json:"cell"` // "MCC-MNC-ECI" (ECI in hex) or "MCC-MNC-enb:<eNB ID>" for every cell of an eNodeB
	Latitude  float64 `json:"lat"`
	Longitude float64 `json:"lon"`
	RadiusM   int     `json:"radius_m"` // uncertainty radius
}

// LCS configures location services: GMLC requests over SLg (TS 29.172),
// positioning by an E-SMLC over SLs (TS 29.171) with LPPa and LPP relayed
// by the MME, and cell-ID positioning from configured cell locations.
type LCS struct {
	SLgListen   string `json:"slg_listen,omitempty"`   // explicit loopback TCP endpoint for a GMLC-initiated connection
	GMLCPeerIP  string `json:"gmlc_peer_ip,omitempty"` // permitted TCP source, in addition to GMLCHost and GMLCRealm
	ESMLCSource string `json:"esmlc_source,omitempty"` // optional local SCTP address

	Enabled          bool           `json:"enabled"`
	ESMLC            string         `json:"esmlc"`             // E-SMLC SCTP address "ip[:port]" (9082); empty: cell-ID only
	GMLCRealm        string         `json:"gmlc_realm"`        // realm for LOCATION REPORT requests
	GMLCHost         string         `json:"gmlc_host"`         // optional Destination-Host for LOCATION REPORT
	EmergencyReports bool           `json:"emergency_reports"` // report emergency attach and detach to the GMLC (EPC-LR)
	Cells            []CellLocation `json:"cells"`
}

// SGSNPeer is an S4-SGSN reached over S3 (TS 29.274).
type SGSNPeer struct {
	Name    string   `json:"name"`
	Address string   `json:"address"` // GTP-C address, optionally "ip:port"
	RAIs    []string `json:"rais"`    // routing areas it serves, "MCC-MNC-LAC-RAC"; RAC "*" for every RAC
	RNCs    []int    `json:"rncs"`    // RNC IDs it controls (handover targets)
}

// S3 configures interworking with 2G/3G S4-SGSNs: idle mode mobility,
// identification, PS handover and suspend for CS fallback to GERAN.
type S3 struct {
	Enabled bool       `json:"enabled"`
	SGSNs   []SGSNPeer `json:"sgsns"`
}

// HA configures hot standby: the active MME replicates every UE context to
// its standby, which takes over the service addresses and contexts when
// the active stops answering.
type HA struct {
	Enabled      bool   `json:"enabled"`
	Role         string `json:"role"`          // initial role: "primary" or "secondary"
	Listen       string `json:"listen"`        // replication listener "ip:port"
	Peer         string `json:"peer"`          // the other MME's replication address
	SecretFile   string `json:"secret_file"`   // shared key authenticating the replication link
	HeartbeatMs  int    `json:"heartbeat_ms"`  // heartbeat interval
	DeadAfterMs  int    `json:"dead_after_ms"` // silence after which the standby takes over
	TakeoverHook string `json:"takeover_hook"` // command run when this MME becomes active (e.g. add the service IP)
	ReleaseHook  string `json:"release_hook"`  // command run when it hands the role back
}

// Admission restricts which subscribers may register, for staged roll-out
// next to a live MME: only listed IMSIs (or prefixes ending in "*") are
// served; others are rejected before the HSS is contacted, so they return
// to the production network undisturbed.
type Admission struct {
	IMSIs       []string `json:"imsis"`        // empty: everyone
	RejectCause int      `json:"reject_cause"` // EMM cause for others; 15 (no suitable cells in TA) by default
}

// Allows reports whether an IMSI may register.
func (a *Admission) Allows(imsi string) bool {
	if len(a.IMSIs) == 0 {
		return true
	}
	for _, e := range a.IMSIs {
		e = strings.TrimSpace(e)
		if e == imsi || (strings.HasSuffix(e, "*") && strings.HasPrefix(imsi, strings.TrimSuffix(e, "*"))) {
			return true
		}
	}
	return false
}

// CIoT configures cellular IoT features (TS 23.401 4.3.17, 4.3.22).
type CIoT struct {
	PSM               bool `json:"psm"`                  // accept power saving mode (T3324 / T3412 extended)
	MaxActiveTimeSec  int  `json:"max_active_time_sec"`  // cap on T3324; 0 accepts what the UE asks
	MaxPeriodicTAUMin int  `json:"max_periodic_tau_min"` // cap on T3412 extended; 0 accepts what the UE asks
	EDRX              bool `json:"edrx"`                 // accept extended idle-mode DRX
	ControlPlane      bool `json:"control_plane"`        // data over NAS with S11-U (control plane CIoT optimisation)
	AttachWithoutPDN  bool `json:"attach_without_pdn"`   // EMM-REGISTERED without PDN connection
	UserPlane         bool `json:"user_plane"`           // user plane CIoT optimisation (S1-U suspend and resume)
}

// PWS configures public warning broadcasts (CMAS / EU-Alert, ETWS). The
// management UI can always send warnings; SBc-AP adds external CBCs.
type PWS struct {
	SBcEnabled           bool     `json:"sbc_enabled"`                      // accept Cell Broadcast Centres over SBc-AP
	SBcPort              int      `json:"sbc_port"`                         // SCTP port, 29168 by default
	SBcAddress           string   `json:"sbc_address,omitempty"`            // dedicated local address; defaults to the S1 addresses
	SBcAllowedPeers      []string `json:"sbc_allowed_peers,omitempty"`      // exact peer IP addresses
	ExerciseOnly         bool     `json:"exercise_only,omitempty"`          // require the guarded CBC and explicitly targeted Exercise warnings
	OperatorExerciseTAIs []string `json:"operator_exercise_tais,omitempty"` // opt-in exact PLMN/TACs for the CBC's one-shot v6 exercise profile
	// EvidenceLog is a JSON-lines file of per-eNodeB warning responses
	// ("s1ap: PWS response area decoded", "... matched transaction",
	// "... transaction complete"), read by the cell broadcast control room.
	EvidenceLog string `json:"evidence_log,omitempty"`
}

// VLR is an MSC/VLR reached over SGs.
type VLR struct {
	Name    string   `json:"name"`    // VLR name (FQDN) used in SGsAP
	Address string   `json:"address"` // SCTP address, optionally "ip:port" (29118)
	LAI     string   `json:"lai"`     // location area for the tracking areas below: "MCC-MNC-LAC"
	TACs    []string `json:"tacs"`    // tracking areas mapped to this VLR; empty matches all
}

// SGs configures CS fallback and SMS over SGs (TS 29.118, TS 23.272).
type SGs struct {
	Enabled bool   `json:"enabled"`
	MMEName string `json:"mme_name"` // empty: mmec..mmegi..mme.epc.mnc..mcc..3gppnetwork.org
	VLRs    []VLR  `json:"vlrs"`
	SMSOnly bool   `json:"sms_only"` // offer SMS over SGs but no CS fallback
}

// ParseLAI parses "MCC-MNC-LAC" (LAC decimal or 0x hex).
func ParseLAI(s string) (ident.PLMN, uint16, error) {
	parts := strings.Split(s, "-")
	if len(parts) != 3 {
		return ident.PLMN{}, 0, fmt.Errorf("LAI %q must be MCC-MNC-LAC", s)
	}
	p, err := ident.NewPLMN(parts[0], parts[1])
	if err != nil {
		return ident.PLMN{}, 0, err
	}
	lac, err := strconv.ParseUint(parts[2], 0, 16)
	if err != nil || lac == 0 || lac == 0xfffe {
		return ident.PLMN{}, 0, fmt.Errorf("invalid LAC in %q", s)
	}
	return p, uint16(lac), nil
}

// SCTPAddr returns the VLR's SCTP address and port.
func (v *VLR) SCTPAddr() (net.IP, int, error) {
	host, port := v.Address, 29118
	if h, p, err := net.SplitHostPort(v.Address); err == nil {
		host = h
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return nil, 0, fmt.Errorf("invalid port in %q", v.Address)
		}
		port = n
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, 0, fmt.Errorf("invalid address %q", v.Address)
	}
	return ip, port, nil
}

// EIR configures the equipment identity check over S13 (TS 29.272 6,
// TS 23.401 5.3.2.1 step 5b).
type EIR struct {
	WhitelistPolicy       string `json:"whitelist_policy,omitempty"` // default allow
	BlacklistPolicy       string `json:"blacklist_policy,omitempty"` // default reject
	GreylistPolicy        string `json:"greylist_policy,omitempty"`  // empty preserves reject_greylisted
	IncludeIMEICheckDigit bool   `json:"include_imei_check_digit"`   // send a 15-digit IMEI on S13
	TimeoutMs             int    `json:"timeout_ms,omitempty"`       // zero inherits Diameter request timeout
	Enabled               bool   `json:"enabled"`
	Realm                 string `json:"realm"`             // empty: the operator's HSS realm
	Host                  string `json:"host"`              // optional Destination-Host
	OnError               string `json:"on_error"`          // "allow" (default) or "reject" when the EIR cannot answer
	RejectGreylisted      bool   `json:"reject_greylisted"` // greylisted equipment is otherwise only logged
}

// Web configures the management UI and API.
type Web struct {
	OAMListen string `json:"oam_listen,omitempty"` // dedicated loopback HTTP listener for aggregate monitoring

	ServingReadiness  bool   `json:"serving_readiness,omitempty"` // provide a strict, loopback-only multi-peer readiness probe
	Listen            string `json:"listen"`
	TLS               string `json:"tls"`
	CertFile          string `json:"cert_file"`
	KeyFile           string `json:"key_file"`
	AdminUser         string `json:"admin_user"`
	AdminPasswordHash string `json:"admin_password_hash"`
	SessionHours      int    `json:"session_hours"`
	MetricsPublic     bool   `json:"metrics_public"`
}

// Log configures logging.
type Log struct {
	Level       string `json:"level"`
	Format      string `json:"format"`
	BufferLines int    `json:"buffer_lines"`
}

// Default returns a configuration that works out of the box on a single
// host: test PLMN 001-01, an HSS at 127.0.0.1:3868, auto-detected addresses.
func Default() *Config {
	return &Config{
		MME: MME{Name: "hyperion-mme", GroupID: 1, Code: 1, RelativeCapacity: 255, MaxUEs: 100000, DrainSeconds: 10},
		Network: Network{S1Addresses: []string{Auto}, S1Port: 36412, S11Address: Auto, S11Port: 2123,
			SCTPStreams: 16, SCTPRTOMinMs: 500, SCTPRTOMaxMs: 5000, SCTPRTOInitMs: 1000},
		Operators: []Operator{{
			Name: "Hyperion", MCC: "001", MNC: "01", TACs: []string{"1-100"},
			FullName: "Hyperion", ShortName: "Hyperion", IMSVoPS: true,
			DNS:              []string{"1.1.1.1", "8.8.8.8"},
			EmergencyNumbers: []nas.EmergencyNumber{{Categories: 0x1f, Number: "999"}, {Categories: 0x1f, Number: "112"}},
		}},
		Diameter: Diameter{OriginHost: Auto, OriginRealm: Auto, WatchdogSec: 30, RequestTimeoutMs: 3000,
			Peers: []DiameterPeer{{Name: "hss", Address: "127.0.0.1:3868", Transport: "tcp"}}},
		Gateways: Gateways{EchoIntervalSec: 30, T3Ms: 3000, N3: 3, UseSubscribedPGW: true, Restoration: "reattach"},
		NAS: NAS{Integrity: []string{"EIA2", "EIA1", "EIA3"}, Ciphering: []string{"EEA2", "EEA1", "EEA3", "EEA0"},
			T3412Min: 54, T3402Min: 12, T3450Sec: 6, T3460Sec: 6, T3470Sec: 6, T3422Sec: 6, T3485Sec: 8, T3489Sec: 4,
			T3413Sec: 4, PagingRetries: 2, ImplicitDetachMin: 4, DeregisteredRetentionMin: 60,
			AlwaysAuthenticate: true, RequestIMEISV: true, EMMInformation: true, NITZEnabled: true, CombinedAttachCause: 18, TAIListSize: 16, T3346MinMin: 15, T3346MaxMin: 30},
		EIR:       EIR{OnError: "allow"},
		PWS:       PWS{SBcPort: 29168},
		Admission: Admission{RejectCause: 15},
		CIoT:      CIoT{PSM: true, EDRX: true, ControlPlane: true, AttachWithoutPDN: true, UserPlane: true},
		SMS:       SMS{Mode: "sgs", CPTimerSec: 8, DeliveryTimeoutSec: 45},
		HA:        HA{HeartbeatMs: 200, DeadAfterMs: 1500},
		Pool:      Pool{TransferGuardSec: 10},
		Web:       Web{Listen: ":8443", TLS: "self-signed", AdminUser: "admin", SessionHours: 12, MetricsPublic: true},
		Log:       Log{Level: "info", Format: "json", BufferLines: 2000},
		StateDir:  "/var/lib/hyperion-mme",
	}
}

// Load reads path; a missing file yields the defaults (created=true).
func Load(path string) (cfg *Config, created bool, err error) {
	cfg = Default()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		cfg.ApplyEnv()
		return cfg, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, false, fmt.Errorf("parse %s: %w", path, err)
	}
	if _, err := StripRemoved(b); err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	cfg.ApplyEnv()
	return cfg, false, cfg.Validate()
}

// ErrBuiltinHSSRemoved rejects configurations that still rely on the HSS that
// earlier versions ran inside the MME.
var ErrBuiltinHSSRemoved = errors.New("builtin_hss: the MME no longer contains an HSS; run your HSS as its own service and point diameter.peers at it")

// StripRemoved removes settings of features that no longer exist from a JSON
// configuration, so older files still load, and refuses ones that relied on
// them: a "builtin_hss" section that is switched off is dropped, one that is
// switched on is an error.
func StripRemoved(b []byte) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		return nil, err
	}
	raw, ok := top["builtin_hss"]
	if !ok {
		return b, nil
	}
	var old struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.Unmarshal(raw, &old); err == nil && old.Enabled {
		return nil, ErrBuiltinHSSRemoved
	}
	delete(top, "builtin_hss")
	return json.Marshal(top)
}

// Save writes the configuration atomically.
func (c *Config) Save(path string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Clone deep-copies the configuration.
func (c *Config) Clone() *Config {
	b, _ := json.Marshal(c)
	out := &Config{}
	_ = json.Unmarshal(b, out)
	return out
}

// ApplyEnv applies container-friendly environment overrides.
func (c *Config) ApplyEnv() {
	if v := os.Getenv("HYPERION_MME_S1_ADDRESSES"); v != "" {
		c.Network.S1Addresses = strings.Split(v, ",")
	}
	if v := os.Getenv("HYPERION_MME_S11_ADDRESS"); v != "" {
		c.Network.S11Address = v
	}
	if v := os.Getenv("HYPERION_MME_INTERFACE"); v != "" {
		c.Network.Interface = v
	}
	if v := os.Getenv("HYPERION_MME_WEB_LISTEN"); v != "" {
		c.Web.Listen = v
	}
	if v := os.Getenv("HYPERION_MME_LOG_LEVEL"); v != "" {
		c.Log.Level = v
	}
	if v := os.Getenv("HYPERION_MME_STATE_DIR"); v != "" {
		c.StateDir = v
	}
	if v := os.Getenv("HYPERION_MME_ADMIN_PASSWORD_HASH"); v != "" {
		c.Web.AdminPasswordHash = v
	}
}

// InRanges reports whether v is matched by any "N" or "A-B" entry. An empty
// list matches everything.
func InRanges(ranges []string, v uint16) bool {
	if len(ranges) == 0 {
		return true
	}
	for _, r := range ranges {
		r = strings.TrimSpace(r)
		if r == "*" {
			return true
		}
		lo, hi, err := ParseRange(r)
		if err == nil && v >= lo && v <= hi {
			return true
		}
	}
	return false
}

// ParseRange parses "N", "0xN" or "A-B".
func ParseRange(r string) (lo, hi uint16, err error) {
	parse := func(s string) (uint16, error) {
		v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 16)
		return uint16(v), err
	}
	if i := strings.Index(r, "-"); i > 0 {
		if lo, err = parse(r[:i]); err != nil {
			return
		}
		if hi, err = parse(r[i+1:]); err != nil {
			return
		}
		if hi < lo {
			err = fmt.Errorf("bad range %q", r)
		}
		return
	}
	lo, err = parse(r)
	return lo, lo, err
}

// Validate checks the configuration for errors an operator can fix.
func (c *Config) Validate() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if c.PWS.SBcAddress != "" && (net.ParseIP(c.PWS.SBcAddress) == nil || net.ParseIP(c.PWS.SBcAddress).IsUnspecified()) {
		add("pws.sbc_address must be a specific local IP address")
	}
	for _, peer := range c.PWS.SBcAllowedPeers {
		if ip := net.ParseIP(peer); ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			add("pws.sbc_allowed_peers contains an invalid peer address")
		}
	}
	for _, value := range c.PWS.OperatorExerciseTAIs {
		plmn, tac, ok := strings.Cut(value, "/")
		p, plmnErr := ident.ParsePLMN(plmn)
		n, tacErr := strconv.ParseUint(tac, 10, 16)
		if !c.PWS.ExerciseOnly || !ok || plmnErr != nil || tacErr != nil || (ident.TAI{PLMN: p, TAC: uint16(n)}).String() != value {
			add("pws.operator_exercise_tais requires exercise-only mode and canonical MCC-MNC/TAC entries")
		}
	}

	if p := c.PWS.EvidenceLog; p != "" && (!filepath.IsAbs(p) || filepath.Clean(p) != p) {
		add("pws.evidence_log must be a clean absolute path")
	}
	if c.PWS.SBcPort < 0 || c.PWS.SBcPort > 65535 {
		add("pws.sbc_port is outside the valid port range")
	}
	if c.PWS.ExerciseOnly && (!c.PWS.SBcEnabled || c.PWS.SBcAddress == "" || len(c.PWS.SBcAllowedPeers) == 0) {
		add("pws.exercise_only requires a dedicated enabled SBc listener and explicit CBC peers")
	}
	if c.MME.Name == "" {
		add("mme.name is required")
	}
	if c.MME.GroupID == 0 {
		add("mme.group_id must be non-zero")
	}
	if len(c.Operators) == 0 {
		add("at least one operator (served PLMN) is required")
	}
	seen := map[string]bool{}
	for i, o := range c.Operators {
		p, err := ident.NewPLMN(o.MCC, o.MNC)
		if err != nil {
			add("operators[%d]: %v", i, err)
			continue
		}
		if seen[p.String()] {
			add("operators[%d]: duplicate PLMN %s", i, p)
		}
		seen[p.String()] = true
		for _, t := range o.TACs {
			if t != "*" {
				if _, _, err := ParseRange(t); err != nil {
					add("operators[%d].tacs: %v", i, err)
				}
			}
		}
		for _, e := range o.EquivalentPLMNs {
			if _, err := ident.ParsePLMN(e); err != nil {
				add("operators[%d].equivalent_plmns: %v", i, err)
			}
		}
		for _, d := range append(append([]string{}, o.DNS...), o.PCSCF...) {
			if net.ParseIP(d) == nil {
				add("operators[%d]: invalid address %q", i, d)
			}
		}
	}
	if path := c.Gateways.RecoveryCounterFile; path != "" {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			add("gateways.recovery_counter_file must be a clean absolute file path")
		}
		if c.HA.Enabled {
			add("gateways.recovery_counter_file is for single-owner cold starts and cannot be combined with ha.enabled")
		}
	}
	for _, list := range [][]Gateway{c.Gateways.SGW, c.Gateways.PGW} {
		for _, g := range list {
			if net.ParseIP(g.Address) == nil {
				add("gateway %q: invalid address %q", g.Name, g.Address)
			}
		}
	}
	for _, a := range c.Network.S1Addresses {
		if a != Auto && net.ParseIP(a) == nil {
			add("network.s1_addresses: invalid %q", a)
		}
	}
	if c.Network.S11Address != Auto && c.Network.S11Address != "" && net.ParseIP(c.Network.S11Address) == nil {
		add("network.s11_address: invalid %q", c.Network.S11Address)
	}
	if path := c.NAS.IMSIPv6PolicyFile; path != "" && (!filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/") {
		add("nas.ims_ipv6_policy_file must be a clean absolute file path")
	}
	for _, alg := range c.NAS.Integrity {
		if _, ok := AlgID(alg); !ok || !strings.HasPrefix(strings.ToUpper(alg), "EIA") {
			add("nas.integrity: unknown algorithm %q", alg)
		}
	}
	for _, alg := range c.NAS.Ciphering {
		if _, ok := AlgID(alg); !ok || !strings.HasPrefix(strings.ToUpper(alg), "EEA") {
			add("nas.ciphering: unknown algorithm %q", alg)
		}
	}
	if len(c.NAS.Integrity) == 0 {
		add("nas.integrity needs at least one algorithm")
	}
	names := map[string]bool{}
	for i, p := range c.Pool.Peers {
		if p.Name == "" || names[p.Name] {
			add("pool.peers[%d]: a unique name is required", i)
		}
		names[p.Name] = true
		if k := strings.ToLower(p.Kind); k != "" && k != "mme" && k != "amf" {
			add("pool.peers[%d]: kind must be \"mme\" or \"amf\"", i)
		}
		if _, err := p.GTPAddr(); err != nil {
			add("pool.peers[%d]: %v", i, err)
		}
		for _, pl := range p.PLMNs {
			if _, err := ident.ParsePLMN(pl); err != nil {
				add("pool.peers[%d].plmns: %v", i, err)
			}
		}
		for _, cd := range p.Codes {
			if cd < 0 || cd > 255 {
				add("pool.peers[%d].codes: %d out of range", i, cd)
			}
		}
		if p.IsAMF() && p.AMFSet > 1023 {
			add("pool.peers[%d].amf_set_id must be below 1024", i)
		}
		if !p.IsAMF() && p.GroupID == c.MME.GroupID {
			for _, cd := range p.Codes {
				if cd == int(c.MME.Code) {
					add("pool.peers[%d]: MMEGI/MMEC %d/%d is this MME's own identity", i, p.GroupID, cd)
				}
			}
		}
		for _, t := range p.TACs {
			if t != "*" {
				if _, _, err := ParseRange32(t); err != nil {
					add("pool.peers[%d].tacs: %v", i, err)
				}
			}
		}
	}
	for i, v := range c.SGs.VLRs {
		if v.Name == "" {
			add("sgs.vlrs[%d]: name is required", i)
		}
		if _, _, err := v.SCTPAddr(); err != nil {
			add("sgs.vlrs[%d]: %v", i, err)
		}
		if _, _, err := ParseLAI(v.LAI); err != nil {
			add("sgs.vlrs[%d]: %v", i, err)
		}
		for _, t := range v.TACs {
			if t != "*" {
				if _, _, err := ParseRange(t); err != nil {
					add("sgs.vlrs[%d].tacs: %v", i, err)
				}
			}
		}
	}
	for _, e := range c.Admission.IMSIs {
		if d := strings.TrimSuffix(strings.TrimSpace(e), "*"); d == "" || strings.Trim(d, "0123456789") != "" || len(d) > 15 {
			add("admission.imsis: %q is not an IMSI or IMSI prefix", e)
		}
	}
	if rc := c.Admission.RejectCause; rc != 0 && (rc < 2 || rc > 111) {
		add("admission.reject_cause: %d is not an EMM cause", rc)
	}
	if c.SGs.Enabled && len(c.SGs.VLRs) == 0 {
		add("sgs.enabled needs at least one VLR")
	}
	hasApp := func(app string) bool {
		for _, p := range c.Diameter.Peers {
			for _, a := range p.Applications {
				if strings.EqualFold(a, app) {
					return true
				}
			}
		}
		return false
	}
	if s := c.Diameter.SourceAddress; s != "" && !strings.EqualFold(s, "s11") && net.ParseIP(s) == nil {
		add("diameter.source_address %q: use s11 or an IP address", s)
	}
	for _, p := range c.Diameter.Peers {
		for _, a := range p.Applications {
			if _, ok := DiameterApps[strings.ToLower(a)]; !ok {
				add("diameter.peers %q: unknown application %q (s6a, s13, sgd, t6a, slg)", p.Name, a)
			}
		}
	}
	if c.SMS.AlertServiceCentreOnReachable && (!c.SMS.SGd() || c.SMS.ServiceCentreAddress == "") {
		add("sms.alert_service_centre_on_reachable requires SGd and sms.service_centre_address")
	}
	if c.SMS.DirectMTReplay {
		owners := 0
		for _, peer := range c.Diameter.Peers {
			if !strings.EqualFold(peer.Host, c.SMS.SMSCHost) || !strings.EqualFold(peer.Realm, c.SMS.SMSCRealm) {
				continue
			}
			for _, app := range peer.Applications {
				if strings.EqualFold(app, "sgd") {
					owners++
					break
				}
			}
		}
		if !c.SMS.SGd() || c.SMS.SMSCHost == "" || c.SMS.SMSCRealm == "" || owners != 1 {
			add("sms.direct_mt_replay requires SGd and exactly one direct SGd peer matching sms.smsc_host and sms.smsc_realm")
		}
	}
	if c.SMS.TopLevelMSISDN && !c.SMS.SGd() {
		add("sms.top_level_msisdn requires SGd")
	}
	if c.SMS.SubscribeEPSOnlyAttach && (!c.SMS.SGd() || c.SMS.MMENumber == "") {
		add("sms.subscribe_eps_only_attach requires SGd and sms.mme_number")
	}
	if v := c.SMS.ServiceCentreAddress; v != "" && (!c.SMS.SGd() || strings.Trim(v, "0123456789") != "" || len(v) > 15) {
		add("sms.service_centre_address requires SGd and 1-15 E.164 digits")
	}
	switch strings.ToLower(c.SMS.Mode) {
	case "", "sgs", "off":
	case "sgd":
		if !hasApp("sgd") {
			add("sms.mode sgd needs a diameter peer with the sgd application (the SMS centre)")
		}
		if strings.Trim(c.SMS.MMENumber, "0123456789") != "" || len(c.SMS.MMENumber) > 15 {
			add("sms.mme_number must be E.164 digits")
		}
		if c.SMS.LAI != "" {
			if _, _, err := ParseLAI(c.SMS.LAI); err != nil {
				add("sms.lai: %v", err)
			}
		}
	default:
		add("sms.mode must be sgs, sgd or off")
	}
	if c.SCEF.Enabled && !hasApp("t6a") {
		add("scef.enabled needs a diameter peer with the t6a application")
	}
	for _, cl := range c.LCS.Cells {
		if _, _, err := ParseCellRef(cl.Cell); err != nil {
			add("lcs.cells %q: %v", cl.Cell, err)
		}
		if cl.Latitude < -90 || cl.Latitude > 90 || cl.Longitude < -180 || cl.Longitude > 180 {
			add("lcs.cells %q: coordinates out of range", cl.Cell)
		}
	}
	if c.LCS.SLgListen != "" {
		host, port, err := net.SplitHostPort(c.LCS.SLgListen)
		n, portErr := strconv.Atoi(port)
		if err != nil || !net.ParseIP(host).IsLoopback() || portErr != nil || n < 1 || n > 65535 {
			add("lcs.slg_listen requires a loopback IP address and port")
		}
		if !c.LCS.Enabled || !net.ParseIP(c.LCS.GMLCPeerIP).IsLoopback() || strings.TrimSpace(c.LCS.GMLCHost) == "" || strings.TrimSpace(c.LCS.GMLCRealm) == "" {
			add("lcs.slg_listen requires enabled LCS, gmlc_host, gmlc_realm and a loopback gmlc_peer_ip")
		}
	} else if c.LCS.GMLCPeerIP != "" {
		add("lcs.gmlc_peer_ip requires slg_listen")
	}
	if c.LCS.ESMLCSource != "" && (c.LCS.ESMLC == "" || net.ParseIP(c.LCS.ESMLCSource) == nil) {
		add("lcs.esmlc_source requires an IP address and configured esmlc")
	}
	if c.LCS.Enabled && c.LCS.GMLCRealm != "" && c.LCS.SLgListen == "" && !hasApp("slg") {
		add("lcs.gmlc_realm needs a diameter peer with the slg application")
	}
	for _, sg := range c.S3.SGSNs {
		if sg.Address == "" {
			add("s3.sgsns %q: address is required", sg.Name)
		}
		for _, r := range sg.RAIs {
			if _, err := ParseRAIPattern(r); err != nil {
				add("s3.sgsns %q: %v", sg.Name, err)
			}
		}
	}
	if c.HA.Enabled {
		if r := strings.ToLower(c.HA.Role); r != "primary" && r != "secondary" {
			add("ha.role must be primary or secondary")
		}
		if c.HA.Listen == "" || c.HA.Peer == "" || c.HA.SecretFile == "" {
			add("ha needs listen, peer and secret_file")
		}
		if c.HA.HeartbeatMs <= 0 || c.HA.DeadAfterMs < 3*c.HA.HeartbeatMs {
			add("ha.dead_after_ms must be at least three heartbeats")
		}
	}
	for _, item := range []struct{ name, value string }{
		{"on_error", c.EIR.OnError}, {"whitelist_policy", c.EIR.WhitelistPolicy},
		{"blacklist_policy", c.EIR.BlacklistPolicy}, {"greylist_policy", c.EIR.GreylistPolicy},
	} {
		if p := strings.ToLower(item.value); p != "" && p != "allow" && p != "reject" {
			add("eir.%s must be allow or reject", item.name)
		}
	}
	if c.EIR.TimeoutMs < 0 {
		add("eir.timeout_ms cannot be negative")
	}
	if c.Web.OAMListen != "" {
		if err := ValidateOAMListener(c.Web.OAMListen); err != nil {
			add("web.oam_listen: %v", err)
		}
		if c.Web.OAMListen == c.Web.Listen {
			add("web.oam_listen must be separate from the management listener")
		}
	}

	if c.Web.ServingReadiness {
		host, _, err := net.SplitHostPort(c.Web.Listen)
		if err != nil || !net.ParseIP(host).IsLoopback() || c.Web.TLS == "off" {
			add("web.serving_readiness requires a TLS listener on an explicit loopback IP")
		}
		if len(c.Diameter.Peers) == 0 || len(c.Gateways.SGW) == 0 || c.Gateways.EchoIntervalSec <= 0 {
			add("web.serving_readiness requires external Diameter and monitored SGW peers")
		}
		for _, p := range c.Diameter.Peers {
			if p.Host == "" || p.Realm == "" || len(p.Applications) == 0 {
				add("web.serving_readiness requires an explicit Diameter peer identity, realm and applications")
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// AlgID maps "EIA2"/"EEA0"... to the algorithm number.
func AlgID(s string) (uint8, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) != 4 || (s[:3] != "EIA" && s[:3] != "EEA") || s[3] < '0' || s[3] > '3' {
		return 0, false
	}
	return s[3] - '0', true
}

// ParseCellRef parses a cell location key: "MCC-MNC-ECI" with a hex E-UTRAN
// cell identity, or "MCC-MNC-enb:ID" for every cell of an eNodeB. The
// returned mask selects the bits of the ECI that must match.
func ParseCellRef(s string) (ident.ECGI, uint32, error) {
	parts := strings.Split(strings.TrimSpace(s), "-")
	if len(parts) != 3 {
		return ident.ECGI{}, 0, fmt.Errorf("%q is not MCC-MNC-ECI or MCC-MNC-enb:ID", s)
	}
	p, err := ident.NewPLMN(parts[0], parts[1])
	if err != nil {
		return ident.ECGI{}, 0, err
	}
	if id, ok := strings.CutPrefix(strings.ToLower(parts[2]), "enb:"); ok {
		v, err := strconv.ParseUint(id, 0, 20)
		if err != nil {
			return ident.ECGI{}, 0, fmt.Errorf("%q: eNB ID must be 0-1048575", s)
		}
		return ident.ECGI{PLMN: p, ECI: uint32(v) << 8}, 0x0fffff00, nil
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(parts[2]), "0x"), 16, 28)
	if err != nil {
		return ident.ECGI{}, 0, fmt.Errorf("%q: ECI must be 28-bit hex", s)
	}
	return ident.ECGI{PLMN: p, ECI: uint32(v)}, 0x0fffffff, nil
}

// RAIPattern is a routing area served by an SGSN (RAC -1 matches any).
type RAIPattern struct {
	PLMN ident.PLMN
	LAC  uint16
	RAC  int
}

// ParseRAIPattern parses "MCC-MNC-LAC-RAC" where RAC may be "*".
func ParseRAIPattern(s string) (RAIPattern, error) {
	parts := strings.Split(strings.TrimSpace(s), "-")
	if len(parts) != 4 {
		return RAIPattern{}, fmt.Errorf("%q is not MCC-MNC-LAC-RAC", s)
	}
	p, lac, err := ParseLAI(strings.Join(parts[:3], "-"))
	if err != nil {
		return RAIPattern{}, err
	}
	r := RAIPattern{PLMN: p, LAC: lac, RAC: -1}
	if parts[3] != "*" {
		v, err := strconv.ParseUint(parts[3], 0, 8)
		if err != nil {
			return RAIPattern{}, fmt.Errorf("%q: RAC must be 0-255 or *", s)
		}
		r.RAC = int(v)
	}
	return r, nil
}
