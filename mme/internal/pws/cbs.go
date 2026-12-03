// Package pws encodes Public Warning System broadcasts (TS 23.041): the
// CBS data carried in S1AP WRITE-REPLACE WARNING for CMAS / EU-Alert and
// ETWS, message identifiers by alert category, and serial numbers.
package pws

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// Message identifiers by category (TS 23.041 9.4.1.2.2). EU-Alert uses the
// CMAS identifiers: level 1 = presidential, 2 = extreme, 3 = severe.
var Categories = map[string]uint16{
	"presidential": 4370, // EU-Alert level 1 / national alert
	"extreme":      4371,
	"severe":       4373,
	"amber":        4379,
	"test":         4380,
	"exercise":     4381,
	"operator":     4382,
	"earthquake":   4352, // ETWS
	"tsunami":      4353,
	"etws-test":    4355,
}

// IsETWS reports whether a message identifier is an ETWS one (primary
// notification needs a Warning Type).
func IsETWS(id uint16) bool { return id >= 4352 && id <= 4359 }

// WarningType returns the ETWS Warning Type for an identifier (TS 23.041
// 9.3.24): type in bits 16-10, emergency user alert and popup set.
func WarningType(id uint16) []byte {
	t := uint16(4) // other
	switch id {
	case 4352:
		t = 0
	case 4353:
		t = 1
	case 4354:
		t = 2
	case 4355:
		t = 3
	}
	v := t<<9 | 1<<8 | 1<<7
	return []byte{byte(v >> 8), byte(v)}
}

// Geographical scope values for serial numbers.
const (
	ScopeCellImmediate = 0
	ScopePLMN          = 1
	ScopeTA            = 2
)

// SerialNumber builds a serial number (TS 23.041 9.4.1.2.1).
func SerialNumber(scope uint8, code uint16, update uint8) uint16 {
	return uint16(scope&3)<<14 | (code&0x3ff)<<4 | uint16(update&0x0f)
}

const (
	pageOctets = 82
	maxPages   = 15
)

var gsm7 = func() map[rune]byte {
	m := map[rune]byte{'@': 0x00, '$': 0x02, '\n': 0x0a, '\r': 0x0d, '_': 0x11, ' ': 0x20}
	for c := '!'; c <= '~'; c++ {
		switch c {
		case '$', '@', '[', '\\', ']', '^', '_', '`', '{', '|', '}', '~':
		default:
			m[c] = byte(c)
		}
	}
	m['£'], m['¥'], m['é'], m['è'], m['ü'], m['ö'], m['ä'] = 0x01, 0x03, 0x05, 0x04, 0x7e, 0x7c, 0x7b
	return m
}()

// Content encodes warning text as CBS data for E-UTRAN (TS 23.041
// 9.4.2.2.5): number of pages, then 82-octet pages each followed by its
// information length. GSM 7-bit is used when possible, UCS2 otherwise. It
// returns the data coding scheme and the content.
func Content(text string) (uint8, []byte, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, nil, errors.New("pws: empty warning text")
	}
	var dcs uint8
	var pages [][]byte
	if septets, ok := toGSM7(text); ok {
		dcs = 0x0f // GSM 7 bit default alphabet, language unspecified
		const perPage = pageOctets * 8 / 7
		for len(septets) > 0 {
			n := min(len(septets), perPage)
			pages = append(pages, pack7(septets[:n]))
			septets = septets[n:]
		}
	} else {
		dcs = 0x48 // UCS2
		u := utf16.Encode([]rune(text))
		const perPage = pageOctets / 2
		for len(u) > 0 {
			n := min(len(u), perPage)
			var p []byte
			for _, c := range u[:n] {
				p = append(p, byte(c>>8), byte(c))
			}
			pages = append(pages, p)
			u = u[n:]
		}
	}
	if len(pages) > maxPages {
		return 0, nil, fmt.Errorf("pws: warning text needs %d pages, at most %d allowed", len(pages), maxPages)
	}
	out := []byte{byte(len(pages))}
	for _, p := range pages {
		page := make([]byte, pageOctets)
		copy(page, p)
		for i := len(p); i < pageOctets; i++ {
			page[i] = 0x0d // padding: carriage return (TS 23.038 6.1.2.3.1)
			if dcs == 0x48 {
				page[i] = 0
			}
		}
		out = append(out, page...)
		out = append(out, byte(len(p)))
	}
	return dcs, out, nil
}

func toGSM7(s string) ([]byte, bool) {
	var out []byte
	for _, r := range s {
		c, ok := gsm7[r]
		if !ok {
			return nil, false
		}
		out = append(out, c)
	}
	return out, true
}

func pack7(septets []byte) []byte {
	var out []byte
	var acc uint32
	var nb uint
	for _, s := range septets {
		acc |= uint32(s&0x7f) << nb
		nb += 7
		for nb >= 8 {
			out = append(out, byte(acc))
			acc >>= 8
			nb -= 8
		}
	}
	if nb > 0 {
		out = append(out, byte(acc))
	}
	return out
}
