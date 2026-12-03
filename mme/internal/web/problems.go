package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/mme/internal/logx"
	"lodestarnetworks.co.uk/mme/internal/mme"
)

// The problems view groups warnings, errors and failed procedures and says
// in plain English what each one means and what to check. Text here is shown
// in the web UI as is.

type problemView struct {
	logx.Problem
	Area    string `json:"area"`
	Meaning string `json:"meaning,omitempty"`
	Check   string `json:"check,omitempty"`
}

type failureView struct {
	mme.Failure
	Label     string `json:"label"`      // the procedure in plain English
	CauseName string `json:"cause_name"` // the cause in plain English
	Meaning   string `json:"meaning"`    // what it usually means
	Expected  bool   `json:"expected"`   // normal network behaviour rather than a fault
}

type problemsReport struct {
	logx.ProblemReport
	Problems     []problemView `json:"problems"`
	Failures     []failureView `json:"failures"`
	FailuresHour uint64        `json:"failures_last_hour"`
	FailuresAll  uint64        `json:"failures_total"` // since FailSince
	FailSince    time.Time     `json:"failures_since"`
}

func (s *Server) problems(w http.ResponseWriter, r *http.Request) {
	rep := s.d.Ring.Problems()
	out := problemsReport{ProblemReport: rep, Problems: []problemView{}, Failures: []failureView{}}
	for _, p := range rep.Problems {
		area, meaning, check := explainLog(p.Msg, p.Attrs)
		out.Problems = append(out.Problems, problemView{Problem: p, Area: area, Meaning: meaning, Check: check})
	}
	fails, since := s.d.MME.Failures()
	out.FailSince = since
	for _, f := range fails {
		name, meaning, expected := explainCause(f.Procedure, f.Cause, f.Detail)
		out.Failures = append(out.Failures, failureView{Failure: f, Label: procedureLabel(f.Procedure),
			CauseName: name, Meaning: meaning, Expected: expected})
		out.FailuresHour += f.LastHour
		out.FailuresAll += f.Count
	}
	if n, _ := strconv.Atoi(r.URL.Query().Get("summary")); n == 1 {
		// Totals and the most pressing problem only, for the menu badge and
		// the dashboard banner.
		out.Problems, out.Failures = out.Problems[:min(1, len(out.Problems))], nil
	}
	writeJSON(w, out)
}

func (s *Server) clearProblems(w http.ResponseWriter, r *http.Request) {
	s.d.Ring.ClearProblems()
	s.d.MME.ClearFailures()
	s.d.Log.Info("problem counts cleared", "user", r.Header.Get("X-Hyperion-User"))
	writeJSON(w, map[string]bool{"ok": true})
}

type logHint struct{ area, meaning, check string }

// logHints explains the warnings and errors an operator is most likely to
// see. Messages not listed get an area from their wording and no text.
var logHints = map[string]logHint{
	// eNodeBs
	"SCTP association down": {"eNodeBs (S1)",
		"An eNodeB's S1 link to the MME dropped. Phones on its cells lose service until it reconnects.",
		"Check that the eNodeB is powered and reachable (IPsec tunnel, SeGW, routing). It normally reconnects by itself within a minute."},
	"S1 setup rejected: no served PLMN/TAC": {"eNodeBs (S1)",
		"An eNodeB tried to connect, but none of its PLMN and tracking area code pairs are configured on this MME, so it was refused.",
		"Add the eNodeB's tracking area code to the right operator on the Configuration page, or correct the PLMN or TAC on the eNodeB."},
	"error indication from eNB": {"eNodeBs (S1)",
		"An eNodeB reported that it could not process a message from the MME.",
		"Occasional ones are harmless. If one eNodeB keeps sending them, look at the cause in the details and at the eNodeB's software."},
	"S1 reset from eNB": {"eNodeBs (S1)",
		"An eNodeB reset its S1 connection. That releases the radio connections of every phone on it.",
		"Check the eNodeB for a restart or a software fault."},
	"S1AP message before S1 setup": {"eNodeBs (S1)",
		"An eNodeB sent messages before it had finished connecting.",
		"Usually an eNodeB that is restarting or misbehaving."},
	"undecodable S1AP PDU": {"eNodeBs (S1)",
		"The MME could not decode a message from an eNodeB.",
		"Check the eNodeB's software version. If it keeps happening, capture the S1 traffic for analysis."},
	"eNB re-registered on a new association; dropping the old one": {"eNodeBs (S1)",
		"An eNodeB connected again while its old connection was still open, so the old one was closed.",
		"Normal after an eNodeB restart. If it repeats, two eNodeBs may be configured with the same eNodeB ID."},
	"S1AP send failed": {"eNodeBs (S1)",
		"The MME could not send a message to an eNodeB, usually because its link had just gone down.",
		"Check that eNodeB's link."},
	"UE-associated S1AP message without MME-UE-S1AP-ID": {"eNodeBs (S1)",
		"An eNodeB sent a message about a phone without saying which phone.",
		"Check the eNodeB's software."},
	"S1AP message for a UE on another eNB dropped": {"eNodeBs (S1)",
		"An eNodeB sent a message about a phone that is connected through a different eNodeB. The MME ignored it to protect that phone's connection.",
		"An occasional one during handover is harmless. If one eNodeB keeps doing it, that eNodeB is misconfigured or misbehaving."},
	"eNB refused a warning broadcast": {"Public alerts",
		"An eNodeB refused to broadcast a public warning.",
		"Check the eNodeB's cell broadcast settings and the cause in the details."},
	"eNB reports warning broadcast failure": {"Public alerts",
		"An eNodeB reported that a public warning broadcast failed on some of its cells.",
		"Check the eNodeB's cell broadcast support."},

	// HSS and Diameter
	"diameter peer down": {"HSS (S6a)",
		"The Diameter connection to the HSS or another Diameter peer is down. New attaches fail while it is down.",
		"Check that the HSS is running and reachable at the address shown and that its realm and host match the configuration. The MME keeps retrying."},
	"diameter watchdog failed": {"HSS (S6a)",
		"A Diameter peer stopped answering keepalives.",
		"Check the HSS or DRA load and the network path to it."},
	"diameter: undecodable message": {"HSS (S6a)",
		"A Diameter peer sent a message the MME could not decode.",
		"Check the peer's software and Diameter settings."},
	"equipment identity check failed": {"Equipment check (EIR)",
		"The equipment check for a phone could not be completed.",
		"Check the connection to the EIR. Depending on the settings the phone may still be let in."},
	"S6a alert notify failed": {"SMS",
		"The MME could not tell the HSS that a phone is reachable again for waiting SMS.",
		"Check the HSS connection. Waiting messages are delivered when the SMS centre retries."},

	// Gateways
	"gateway path down": {"Gateways (S11)",
		"The MME stopped getting replies from an SGW or PGW. New data connections avoid it and existing ones on it may stop working.",
		"Check that the gateway is running and reachable from the MME's S11 address."},
	"gtpv2: echo failed": {"Gateways (S11)",
		"A gateway did not answer a GTP keepalive.",
		"One miss is harmless. Repeated misses mark the path down."},
	"gateway restart detected": {"Gateways (S11)",
		"A gateway restarted, so the data sessions it held were lost.",
		"Phones set their data connections up again by themselves. Check why the gateway restarted."},
	"restoration: PDN connections lost with gateway": {"Gateways (S11)",
		"Data connections on a restarted or failed gateway were cleared.",
		"Phones reconnect when they next need data."},
	"SGW not responding; trying next gateway": {"Gateways (S11)",
		"An SGW did not answer a session request, so the MME tried the next one.",
		"Check the SGW's health and capacity."},
	"PGW not responding; trying next gateway": {"Gateways (S11)",
		"A PGW did not answer a session request, so the MME tried the next one.",
		"Check the PGW's health and capacity."},
	"PGW restart notification": {"Gateways (S11)",
		"An SGW reported that a PGW restarted.",
		"Phones on that PGW reconnect by themselves. Check why it restarted."},
	"delete session failed": {"Gateways (S11)",
		"A gateway did not confirm removing a data session.",
		"Usually harmless. The gateway may keep a stale session until it cleans up."},
	"delete session rejected": {"Gateways (S11)",
		"A gateway refused to remove a data session, usually because it had already gone.",
		"Usually harmless."},
	"release access bearers failed": {"Gateways (S11)",
		"The SGW did not confirm that a phone went idle.",
		"Check the SGW. Downlink data for idle phones may not wake them up."},
	"release access bearers rejected": {"Gateways (S11)",
		"The SGW refused to mark a phone idle, usually because it no longer had the session.",
		"Usually harmless."},
	"cannot persist GTP restart counter": {"Gateways (S11)",
		"The MME could not save its GTP restart counter, so after a restart the gateways may not notice it restarted.",
		"Check the state directory's permissions and free disk space."},

	// Subscribers
	"procedure failed": {"Subscribers",
		"A procedure for one phone failed part way, such as an attach, update or handover.",
		"The details show which phone and why. Failed procedures below shows whether it is a pattern."},
	"panic in UE procedure; context kept": {"MME",
		"The MME hit an internal error while handling one phone. It kept the phone's context and kept running.",
		"Please report it with the details, which include a stack trace."},
	"undecodable initial NAS message": {"Subscribers",
		"A phone sent a first message the MME could not decode.",
		"Usually a handset bug or radio corruption. If one IMSI keeps doing it, look at that handset."},
	"undecodable uplink NAS": {"Subscribers",
		"A phone sent a message the MME could not decode.",
		"Usually a handset bug or radio corruption."},
	"undecodable uplink NAS dropped": {"Subscribers",
		"A phone sent a message the MME could not decode, so it was dropped.",
		"Usually a handset bug or radio corruption."},
	"discarding unprotected NAS message": {"Subscribers",
		"A phone sent a message without the security protection it needed, so the MME ignored it.",
		"Usually harmless. Many of them from one device can mean a faulty or fake device."},
	"unexpected initial NAS message": {"Subscribers",
		"A phone opened a connection with a message the MME did not expect.",
		"Usually harmless."},

	// Load, availability and the MME itself
	"overload start": {"MME",
		"The MME asked the eNodeBs to hold back new signalling because it is overloaded.",
		"Check CPU load and the attach rate. It stops by itself when the load falls."},
	"address detection": {"MME",
		"Automatic IP address detection reported a problem.",
		"Set the S1 and S11 addresses explicitly on the Configuration page if it picked the wrong interface."},
	"could not write configuration file": {"Configuration",
		"Saving the configuration failed.",
		"Check the permissions of the configuration file and free disk space."},
	"pool peer unreachable": {"MME pool (S10)",
		"Another MME in the pool is not answering. Handovers and updates between the MMEs fail while it is down.",
		"Check the other MME and the path to it."},
	"pool peer restarted": {"MME pool (S10)",
		"Another MME in the pool restarted.",
		"Phones it served register again by themselves."},
	"replication link down": {"Hot standby",
		"The link between the active and the standby MME is down, so the standby cannot take over with current state.",
		"Check the network between the two MMEs and the replication settings."},
	"replication handshake failed": {"Hot standby",
		"The active and standby MME could not set up their replication link.",
		"Check that both use the same replication key and compatible versions."},
	"replication peer rejected": {"Hot standby",
		"The other MME refused the replication link.",
		"Check that both use the same replication key and compatible versions."},
	"taking the active role": {"Hot standby",
		"This MME is taking over as the active MME.",
		"Expected when the other MME fails. Check why it stopped."},
	"another active MME with priority over this one: stepping down": {"Hot standby",
		"Two MMEs were active at the same time, so this one stepped down.",
		"Check the replication link and the fencing settings."},
	"could not start serving after takeover": {"Hot standby",
		"This MME tried to take over but could not open its interfaces.",
		"Check that the service addresses moved to this host."},

	// Other interfaces
	"SGs association down": {"SGs (MSC/VLR)",
		"The SGs link to the MSC/VLR is down. CS fallback and SMS over SGs do not work while it is down.",
		"Check the MSC/VLR and the SCTP path to it."},
	"SLs association to the E-SMLC down": {"Location (SLs)",
		"The link to the E-SMLC is down. Location requests fall back to the serving cell's position.",
		"Check that the E-SMLC is running."},
	"SBc-AP not available": {"Public alerts (SBc)",
		"The cell broadcast interface could not start, so the CBC cannot send warnings through this MME.",
		"Check the SBc listen address on the Configuration page."},
	"SBc-AP error indication from CBC": {"Public alerts (SBc)",
		"The cell broadcast centre reported an error in a message from the MME.",
		"Check the CBC's log for the same time."},
	"cannot open the PWS evidence log; warning deliveries will not be recorded": {"Public alerts",
		"The file that records public warning deliveries could not be opened.",
		"Check the evidence log path and its directory's permissions."},
	"T6a MO data failed": {"IoT (T6a)",
		"Data from an IoT device could not be passed to the SCEF.",
		"Check the SCEF connection."},

	// Web UI
	"web login failed": {"Web UI",
		"Someone entered a wrong username or password on this web interface.",
		"If there are many, check who can reach the web interface."},
	"generated an admin password for the web UI; change it after first login": {"Web UI",
		"No admin password was configured, so the MME generated one.",
		"Sign in with it and change it on the System page."},
	"restart requested from web UI":       {"Web UI", "An operator restarted the MME from the System page.", ""},
	"public warning sent from the web UI": {"Public alerts", "An operator sent a public warning from this web interface.", ""},
}

// areaWords give an area to messages without a hint, by their wording.
var areaWords = []struct{ word, area string }{
	{"diameter", "HSS (S6a)"}, {"hss", "HSS (S6a)"}, {"s6a", "HSS (S6a)"},
	{"sgw", "Gateways (S11)"}, {"pgw", "Gateways (S11)"}, {"gateway", "Gateways (S11)"}, {"gtp", "Gateways (S11)"},
	{"enb", "eNodeBs (S1)"}, {"s1ap", "eNodeBs (S1)"}, {"s1 ", "eNodeBs (S1)"}, {"sctp", "eNodeBs (S1)"},
	{"sgs", "SGs (MSC/VLR)"}, {"vlr", "SGs (MSC/VLR)"},
	{"sbc", "Public alerts"}, {"cbc", "Public alerts"}, {"warning", "Public alerts"},
	{"replication", "Hot standby"}, {"standby", "Hot standby"},
	{"lcs", "Location"}, {"e-smlc", "Location"}, {"location", "Location"},
	{"t6a", "IoT (T6a)"}, {"sms", "SMS"}, {"nas", "Subscribers"}, {"ue ", "Subscribers"},
	{"web", "Web UI"}, {"config", "Configuration"},
}

func explainLog(msg string, attrs map[string]string) (area, meaning, check string) {
	if h, ok := logHints[msg]; ok {
		return h.area, h.meaning, h.check
	}
	l := strings.ToLower(msg) + " "
	for _, a := range areaWords {
		if strings.Contains(l, a.word) {
			return a.area, "", ""
		}
	}
	if attrs["imsi"] != "" {
		return "Subscribers", "", ""
	}
	return "MME", "", ""
}

var procedureLabels = map[string]string{
	"attach":                        "Attach",
	"tau":                           "Tracking area update",
	"service-request":               "Service request",
	"pdn-connectivity":              "Data connection",
	"dedicated-bearer":              "Dedicated bearer (voice or QoS)",
	"s1-handover":                   "Handover (S1)",
	"x2-handover":                   "Handover (X2)",
	"sgw-relocation":                "SGW change",
	"context-transfer":              "Context transfer from another MME",
	"sgs-location-update":           "SGs location update",
	"csfb":                          "CS fallback",
	"sms-mo":                        "SMS from a phone",
	"sms-mt":                        "SMS to a phone",
	"sms-alert":                     "SMS alert to the HSS",
	"location-request":              "Location request",
	"t6a-connect":                   "IoT data connection (T6a)",
	"resume":                        "Connection resume",
	"erab-modification":             "Bearer move (dual connectivity)",
	"pdn-reactivation":              "Data connection reactivation",
	"pdn-deactivation":              "Data connection release",
	"dedicated-bearer-deactivation": "Dedicated bearer release",
}

func procedureLabel(kind string) string {
	if l, ok := procedureLabels[kind]; ok {
		return l
	}
	return strings.ReplaceAll(kind, "-", " ")
}

type causeText struct {
	name, meaning string
	expected      bool // normal behaviour rather than a fault
}

// emmCauses explain EMM causes (TS 24.301 9.9.3.9) sent in attach, tracking
// area update and service rejects.
var emmCauses = map[string]causeText{
	"#2":   {"IMSI unknown in HSS", "The HSS has no subscription for this SIM.", false},
	"#3":   {"Illegal UE", "The phone failed authentication. The SIM's keys do not match the HSS, or the SIM is not one of yours.", false},
	"#5":   {"IMEI not accepted", "The equipment check refused this handset.", false},
	"#6":   {"Illegal ME", "The equipment check blocked this handset.", false},
	"#7":   {"EPS services not allowed", "The subscription does not allow 4G service.", false},
	"#8":   {"EPS and non-EPS services not allowed", "The HSS refused this SIM, usually because it has no subscription for it (Diameter result 5001). The phone stops trying until it restarts or the SIM changes.", false},
	"#9":   {"UE identity cannot be derived by the network", "The MME did not recognise the phone's temporary identity, usually after an MME restart. The phone attaches again by itself.", true},
	"#10":  {"Implicitly detached", "The MME had already dropped this phone's registration, usually after a restart or a long time out of coverage. The phone attaches again by itself.", true},
	"#11":  {"PLMN not allowed", "This SIM's network is not served here, usually a SIM from another network trying your cells.", true},
	"#12":  {"Tracking area not allowed", "The subscription does not allow this tracking area.", false},
	"#13":  {"Roaming not allowed in this tracking area", "The subscription does not allow roaming in this tracking area.", false},
	"#14":  {"EPS services not allowed in this PLMN", "The subscription does not allow 4G service on this network.", false},
	"#15":  {"No suitable cells in tracking area", "This SIM may not use this network, usually a phone from another network or one not on the allow list. The phone looks for another cell.", true},
	"#16":  {"MSC temporarily not reachable", "Combined attach asked for CS service, but the MSC/VLR did not answer.", false},
	"#17":  {"Network failure", "Something in the core failed during the procedure, such as the HSS or a gateway. Look for errors at the same time above.", false},
	"#18":  {"CS domain not available", "The phone asked for 2G or 3G voice fallback, which this network does not offer. It still gets 4G service.", true},
	"#19":  {"ESM failure", "The data connection could not be set up, so the attach failed. Look at the data connection failures for the reason.", false},
	"#20":  {"MAC failure", "The phone rejected the network's authentication. The K or OPc in the HSS probably does not match the SIM.", false},
	"#21":  {"Synch failure", "The SIM's sequence number was out of step with the HSS. The MME resynchronises and retries by itself.", true},
	"#22":  {"Congestion", "The MME turned the phone away because it is overloaded or the attach rate limit was reached. The phone waits and tries again.", false},
	"#23":  {"UE security capabilities mismatch", "The phone reported different security capabilities than it had sent before.", false},
	"#24":  {"Security mode rejected", "The phone refused the security settings the MME chose.", false},
	"#25":  {"Not authorized for this CSG", "The phone may not use this closed subscriber group cell.", false},
	"#26":  {"Non-EPS authentication unacceptable", "The CS domain refused the phone's authentication.", false},
	"#35":  {"Service option not authorized in this PLMN", "The requested service is not allowed on this network.", false},
	"#40":  {"No EPS bearer context activated", "The phone had no data connection left after the update, so it must attach again.", true},
	"#42":  {"Severe network failure", "A serious core network failure stopped the procedure.", false},
	"#95":  {"Semantically incorrect message", "The phone sent a message the MME could not accept.", false},
	"#96":  {"Invalid mandatory information", "The phone's message was missing required information.", false},
	"#97":  {"Message type not implemented", "The phone sent a message type the MME does not support.", false},
	"#98":  {"Message not compatible with the protocol state", "The phone sent a message at an unexpected moment.", false},
	"#111": {"Protocol error", "The phone's message broke the protocol in an unspecified way.", false},
}

// esmCauses explain ESM causes (TS 24.301 9.9.4.4) in data connection rejects.
var esmCauses = map[string]causeText{
	"#8":  {"Operator determined barring", "The subscription bars this data connection.", false},
	"#26": {"Insufficient resources", "The MME or a gateway had no resources left for the connection.", false},
	"#27": {"Missing or unknown APN", "The phone asked for an APN that the subscription or the gateways do not know. Check the APN on the phone and in the HSS.", false},
	"#28": {"Unknown PDN type", "The phone asked for an IP version the network cannot provide.", false},
	"#29": {"User authentication failed", "The PGW refused the data connection's authentication.", false},
	"#30": {"Rejected by the gateway", "The SGW or PGW refused the data connection.", false},
	"#31": {"Request rejected", "The data connection was refused. The detail says why.", false},
	"#32": {"Service option not supported", "The requested service is not supported.", false},
	"#33": {"Requested service option not subscribed", "The subscription does not include this APN.", false},
	"#34": {"Service option temporarily out of order", "The service is temporarily unavailable.", false},
	"#38": {"Network failure", "Something in the core failed while setting up the data connection.", false},
	"#50": {"Only IPv4 allowed", "The phone asked for IPv6 but only IPv4 is allowed. It usually retries with IPv4.", true},
	"#51": {"Only IPv6 allowed", "The phone asked for IPv4 but only IPv6 is allowed. It usually retries with IPv6.", true},
	"#55": {"Multiple connections to one APN not allowed", "The phone already has a connection to this APN.", true},
	"#65": {"Maximum number of bearers reached", "The phone has as many bearers as it can have.", false},
}

// explainCause gives a plain English name and meaning for a failure cause.
func explainCause(kind, cause, detail string) (name, meaning string, expected bool) {
	table := emmCauses
	if kind == "pdn-connectivity" || kind == "dedicated-bearer" {
		table = esmCauses
	}
	if cause != "" {
		if c, ok := table[cause]; ok {
			return cause + " " + c.name, c.meaning, c.expected
		}
		return "Cause " + cause, "", false
	}
	if detail == "" {
		return "No reason given", "", false
	}
	return detail, "", false
}
