package mme

import (
	"errors"
	"sort"
	"time"

	"lodestarnetworks.co.uk/mme/internal/diameter"
)

// NoActiveContexts includes unpublished attach attempts and pending actor work.
// A released, deregistered record retained only for local cleanup can be discarded.
func (m *MME) NoActiveContexts() bool {
	m.ues.mu.RLock()
	defer m.ues.mu.RUnlock()
	for u := range m.ues.set {
		u.mu.Lock()
		snapshot := u.Summary()
		active := u.running || len(u.q) != 0 || snapshot == nil || !snapshot.retainedAfterDetach
		u.mu.Unlock()
		if active {
			return false
		}
	}
	return true
}

// UEs returns published UE summaries sorted by IMSI.
func (m *MME) UEs() []UESummary {
	var out []UESummary
	for _, u := range m.ues.all() {
		if s := u.Summary(); s != nil {
			out = append(out, *s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IMSI < out[j].IMSI })
	return out
}

// UE returns one UE summary.
func (m *MME) UE(imsi string) (*UESummary, bool) {
	u := m.ues.byIMSI(imsi)
	if u == nil {
		return nil, false
	}
	s := u.Summary()
	return s, s != nil
}

// ErrUnknownUE is returned by admin actions for unknown subscribers.
var ErrUnknownUE = errors.New("no context for this IMSI")

// Admin runs an operator action ("detach", "detach-reattach", "release",
// "page", "purge") on a UE and waits for it to be applied.
func (m *MME) Admin(imsi, action string) error {
	u := m.ues.byIMSI(imsi)
	if u == nil {
		return ErrUnknownUE
	}
	done := make(chan error, 1)
	u.post(&evAdmin{action: action, done: done})
	select {
	case err := <-done:
		return err
	case <-time.After(45 * time.Second):
		return errors.New("timed out waiting for the UE context")
	}
}

// DiameterHandler serves HSS-initiated S6a requests (CLR, IDR, DSR, RSR).
func (m *MME) DiameterHandler(id *diameter.Identity) diameter.Handler {
	return func(c *diameter.Conn, req *diameter.Message) *diameter.Message {
		switch {
		case req.App == diameter.AppSGd && req.Code == diameter.CmdTFR && m.cfg.SMS.SGd():
			return m.handleTFR(id, c, req)
		case req.App == diameter.AppT6a && req.Code == diameter.CmdTDR && m.scef != nil:
			return m.handleTDR(id, req)
		case req.App == diameter.AppSLg && req.Code == diameter.CmdPLR && m.cfg.LCS.Enabled:
			return m.handlePLR(id, req)
		case req.App != diameter.AppS6a:
			return nil
		}
		imsi := req.Find(diameter.AVPUserName, 0).String()
		switch req.Code {
		case diameter.CmdCLR:
			typ := req.Find(diameter.AVPCancellationType, diameter.Vendor3GPP).Uint32()
			if u := m.ues.byIMSI(imsi); u != nil {
				u.post(&evCancelLocation{typ: typ})
			}
			m.log.Info("cancel location from HSS", "imsi", imsi, "type", typ, "from", c.PeerHost)
			return diameter.AnswerApp(id, req, diameter.Success, false)
		case diameter.CmdIDR:
			u := m.ues.byIMSI(imsi)
			if u == nil {
				return diameter.AnswerApp(id, req, diameter.ErrorUserUnknown, true)
			}
			if sd := req.Find(diameter.AVPSubscriptionData, diameter.Vendor3GPP); sd != nil {
				m.log.Info("insert subscriber data from HSS (applies at next procedure)", "imsi", imsi)
			}
			return diameter.AnswerApp(id, req, diameter.Success, false)
		case diameter.CmdDSR, diameter.CmdRSR, diameter.CmdNOR:
			return diameter.AnswerApp(id, req, diameter.Success, false)
		}
		return nil
	}
}
