package hss

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"lodestarnetworks.co.uk/mme/internal/diameter"
)

// EquipmentRule gives the status of one IMEI or of every IMEI starting with
// a prefix (for example an 8-digit TAC for a whole handset model).
type EquipmentRule struct {
	IMEI   string `json:"imei"`
	Status string `json:"status"` // blacklisted, greylisted or whitelisted
	Note   string `json:"note,omitempty"`
}

func (r *EquipmentRule) code() (uint32, bool) {
	switch strings.ToLower(r.Status) {
	case "blacklisted":
		return diameter.EquipmentBlacklisted, true
	case "greylisted":
		return diameter.EquipmentGreylisted, true
	case "whitelisted":
		return diameter.EquipmentWhitelisted, true
	}
	return 0, false
}

// Validate checks a rule.
func (r *EquipmentRule) Validate() error {
	if len(r.IMEI) < 6 || len(r.IMEI) > 16 || strings.Trim(r.IMEI, "0123456789") != "" {
		return errors.New("imei must be 6 to 16 digits (a full IMEI or a TAC prefix)")
	}
	if _, ok := r.code(); !ok {
		return errors.New("status must be blacklisted, greylisted or whitelisted")
	}
	return nil
}

// EIR is the built-in Equipment Identity Register answering S13 ME Identity
// Check requests; equipment not listed is whitelisted.
type EIR struct {
	mu    sync.RWMutex
	rules map[string]EquipmentRule
	path  string
	ID    *diameter.Identity
	log   *slog.Logger
}

// OpenEIR loads (or creates) the equipment list at path.
func OpenEIR(path string, id *diameter.Identity, log *slog.Logger) (*EIR, error) {
	e := &EIR{rules: map[string]EquipmentRule{}, path: path, ID: id, log: log}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return e, nil
	case err != nil:
		return nil, err
	}
	var list []EquipmentRule
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for _, r := range list {
		if r.Validate() == nil {
			e.rules[r.IMEI] = r
		}
	}
	return e, nil
}

func (e *EIR) saveLocked() error {
	list := make([]EquipmentRule, 0, len(e.rules))
	for _, r := range e.rules {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].IMEI < list[j].IMEI })
	b, _ := json.MarshalIndent(list, "", "  ")
	if err := os.MkdirAll(filepath.Dir(e.path), 0o750); err != nil {
		return err
	}
	tmp := e.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, e.path)
}

// Rules lists the configured rules.
func (e *EIR) Rules() []EquipmentRule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]EquipmentRule, 0, len(e.rules))
	for _, r := range e.rules {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IMEI < out[j].IMEI })
	return out
}

// Put adds or replaces a rule.
func (e *EIR) Put(r EquipmentRule) error {
	if err := r.Validate(); err != nil {
		return err
	}
	r.Status = strings.ToLower(r.Status)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules[r.IMEI] = r
	return e.saveLocked()
}

// Delete removes a rule.
func (e *EIR) Delete(imei string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.rules[imei]; !ok {
		return errors.New("no such rule")
	}
	delete(e.rules, imei)
	return e.saveLocked()
}

// Check returns the status for an IMEI: the longest matching rule wins.
func (e *EIR) Check(imei string) (uint32, *EquipmentRule) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var best *EquipmentRule
	for k, r := range e.rules {
		if strings.HasPrefix(imei, k) && (best == nil || len(k) > len(best.IMEI)) {
			rr := r
			best = &rr
		}
	}
	if best == nil {
		return diameter.EquipmentWhitelisted, nil
	}
	c, _ := best.code()
	return c, best
}

// Handle answers an S13 ME-Identity-Check-Request.
func (e *EIR) Handle(req *diameter.Message) *diameter.Message {
	if req.App != diameter.AppS13 || req.Code != diameter.CmdECR {
		return nil
	}
	ti := req.Find(diameter.AVPTerminalInformation, diameter.Vendor3GPP)
	imei := diameter.Find(ti.Children(), diameter.AVPIMEI, diameter.Vendor3GPP)
	if imei == nil {
		return diameter.AnswerS13(e.ID, req, diameter.MissingAVP, false)
	}
	st, rule := e.Check(imei.String())
	if rule != nil {
		e.log.Info("eir: listed equipment", "imei", imei.String(), "status", diameter.EquipmentStatusName(st), "rule", rule.IMEI)
	}
	return diameter.AnswerS13(e.ID, req, diameter.Success, false).Add(diameter.U32(diameter.AVPEquipmentStatus, diameter.Vendor3GPP, st))
}
