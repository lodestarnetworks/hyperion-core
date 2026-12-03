package web

import (
	"strings"
	"testing"
	"unicode"
)

// UI text must be plain: no emojis or other symbols, no em or en dashes, no
// middle dots, ellipses or arrows, and "for example" rather than "e.g.".
func checkUIText(t *testing.T, where, s string) {
	t.Helper()
	for _, r := range s {
		if r > unicode.MaxASCII {
			t.Errorf("%s: non-ASCII character %q in %q", where, r, s)
			return
		}
	}
	for _, bad := range []string{"e.g.", "...", "--", "->", "<-", " - "} {
		if strings.Contains(s, bad) {
			t.Errorf("%s: %q in %q", where, bad, s)
		}
	}
}

func TestProblemTextIsPlain(t *testing.T) {
	for msg, h := range logHints {
		checkUIText(t, "area for "+msg, h.area)
		checkUIText(t, "meaning for "+msg, h.meaning)
		checkUIText(t, "check for "+msg, h.check)
		if h.area == "" || h.meaning == "" {
			t.Errorf("%q has no area or meaning", msg)
		}
	}
	for k, l := range procedureLabels {
		checkUIText(t, "label for "+k, l)
	}
	for _, table := range []map[string]causeText{emmCauses, esmCauses} {
		for k, c := range table {
			checkUIText(t, "cause "+k, c.name)
			checkUIText(t, "cause "+k, c.meaning)
		}
	}
	for _, a := range areaWords {
		checkUIText(t, "area word "+a.word, a.area)
	}
}

func TestExplain(t *testing.T) {
	if area, meaning, _ := explainLog("SCTP association down", nil); area != "eNodeBs (S1)" || meaning == "" {
		t.Fatalf("hinted message: %q %q", area, meaning)
	}
	if area, _, _ := explainLog("diameter: something new", nil); area != "HSS (S6a)" {
		t.Fatalf("area by wording: %q", area)
	}
	if area, _, _ := explainLog("something about a phone", map[string]string{"imsi": "1"}); area != "Subscribers" {
		t.Fatalf("area by attribute: %q", area)
	}
	if name, meaning, expected := explainCause("attach", "#15", ""); !strings.HasPrefix(name, "#15 No suitable cells") || meaning == "" || !expected {
		t.Fatalf("EMM cause: %q %q %v", name, meaning, expected)
	}
	if name, _, _ := explainCause("pdn-connectivity", "#27", ""); name != "#27 Missing or unknown APN" {
		t.Fatalf("ESM cause: %q", name)
	}
	if name, _, _ := explainCause("x2-handover", "", "target eNB rejected"); name != "target eNB rejected" {
		t.Fatalf("detail as reason: %q", name)
	}
}
