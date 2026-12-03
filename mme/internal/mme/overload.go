package mme

// Overload protection (TS 23.401 4.3.7.4): an attach-rate limiter for
// mass re-attach storms, NAS back-off timers (T3346) on congestion rejects,
// and S1AP OVERLOAD START/STOP towards eNBs, plus SON configuration
// transfer relaying (TS 36.413 8.15) within the MME and across the pool.

import (
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"lodestarnetworks.co.uk/mme/internal/gtpv2"
	"lodestarnetworks.co.uk/mme/internal/nas"
	"lodestarnetworks.co.uk/mme/internal/s1ap"
)

// rateLimiter is a token bucket.
type rateLimiter struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

// admitAttach applies the attach rate limit (max_attach_rate per second).
func (m *MME) admitAttach() bool {
	rate := float64(m.cfg.MME.MaxAttachRate)
	if rate <= 0 {
		return true
	}
	l := &m.limiter
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.last.IsZero() {
		l.tokens = rate
	} else {
		l.tokens = min(rate, l.tokens+now.Sub(l.last).Seconds()*rate)
	}
	l.last = now
	if l.tokens < 1 {
		m.throttled.Add(1)
		return false
	}
	l.tokens--
	return true
}

// backoff returns a randomised NAS back-off timer (T3346) so UEs rejected
// for congestion do not all come back at once.
func (m *MME) backoff() []byte { return []byte{nas.GPRSTimer(m.backoffDuration())} }

// backoffDuration picks a back-off time in the configured T3346 range, at
// random so that turned-away UEs do not all come back at once.
func (m *MME) backoffDuration() time.Duration {
	lo, hi := m.cfg.NAS.T3346MinMin, m.cfg.NAS.T3346MaxMin
	if lo <= 0 {
		lo = 15
	}
	if hi < lo {
		hi = lo
	}
	return time.Duration(lo)*time.Minute + time.Duration(rand.Int64N(int64(hi-lo+1)))*time.Minute
}

// withAPNBackoff adds T3396 (Back-off timer IE) to a PDN CONNECTIVITY REJECT
// when a gateway refused the connection for APN congestion, so the UE waits
// before asking for that APN again (TS 24.301 6.5.1.4.2).
func (u *UE) withAPNBackoff(rej *nas.Message, err error) *nas.Message {
	var pe *procErr
	if err != nil && errors.As(err, &pe) && pe.apnCongested {
		rej.Set(nas.FBackoffTimer, []byte{nas.GPRSTimer3(u.m.backoffDuration())})
	}
	return rej
}

// withBackoff adds T3346 to a reject carrying EMM cause #22 (congestion).
func (u *UE) withBackoff(m *nas.Message, cause uint8) *nas.Message {
	if cause == nas.EMMCongestion {
		m.Set(nas.FT3346, u.m.backoff())
	}
	return m
}

// rateOverloaded reports (and resets) whether the limiter rejected attaches
// since the last check.
func (m *MME) rateOverloaded() bool { return m.throttled.Swap(0) > 0 }

// ---- SON configuration transfer ----

func (e *ENB) onConfigurationTransfer(p *s1ap.PDU) {
	m := e.m
	son := p.Get(s1ap.IDSONConfigurationTransferECT)
	if son == nil {
		m.log.Debug("eNB configuration transfer without a SON container", "enb", e.label())
		return
	}
	t, err := s1ap.DecSONTarget(son)
	if err != nil {
		m.log.Warn("undecodable SON configuration transfer", "enb", e.label(), "err", err)
		return
	}
	if tgt := m.findENB(t.ENB); tgt != nil {
		tgt.send(s1ap.MMEConfigurationTransfer(son), false, 0)
		m.met.procs.With("son-transfer", "relayed").Inc()
		return
	}
	if peer := m.peerForTA(t.TAI.PLMN, uint32(t.TAI.TAC), false); peer != nil {
		msg := gtpv2.New(gtpv2.ConfigurationTransferTunnel, 0, true,
			gtpv2.FContainer(0, gtpv2.ContainerEUTRAN, son), targetIDForENB(t).IE())
		m.met.s11.With("tx", gtpv2.MsgName(msg.Type)).Inc()
		m.s11.Send(peer.addr, msg)
		m.met.procs.With("son-transfer", "tunnelled").Inc()
		return
	}
	m.log.Info("SON transfer for an unknown eNB dropped", "from", e.label(), "target", t.ENB.String())
}

// onConfigurationTransferTunnel delivers a SON container relayed by
// another MME of the pool (TS 29.274 7.3.18).
func (m *MME) onConfigurationTransferTunnel(req *gtpv2.Message) {
	_, son, ok := gtpv2.ParseFContainer(req.Find(gtpv2.IEFContainer, 0))
	tid, err := gtpv2.ParseTargetID(req.Find(gtpv2.IETargetID, 0))
	if !ok || err != nil {
		return
	}
	gid, ok := enbForTarget(tid)
	if tgt := m.findENB(gid); ok && tgt != nil {
		tgt.send(s1ap.MMEConfigurationTransfer(son), false, 0)
		m.met.procs.With("son-transfer", "relayed").Inc()
	}
}

// admissionCause is the EMM cause for subscribers outside the allow-list.
func (u *UE) admissionCause() uint8 {
	if c := u.m.cfg.Admission.RejectCause; c > 0 {
		return uint8(c)
	}
	return nas.EMMNoSuitableCellsInTA
}
