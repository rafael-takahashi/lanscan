package oui

import "testing"

func TestShortenStripsCorporateNoise(t *testing.T) {
	// Every one of these is a real string from the nmap/IEEE registries.
	cases := map[string]string{
		"Huawei Technologies Co.,Ltd":   "Huawei",
		"Giga-byte Technology Co.,Ltd.": "Giga-byte",
		"Intel Corporate":               "Intel",
		"Apple, Inc.":                   "Apple",
		"ASRock Incorporation":          "ASRock",
		"Samsung Electronics Co.,Ltd":   "Samsung",
		"TP-LINK TECHNOLOGIES CO.,LTD.": "TP-LINK",
		"Cisco Systems, Inc":            "Cisco Systems",
		"Raspberry Pi Trading Ltd":      "Raspberry Pi Trading",
	}
	for full, want := range cases {
		if got := Shorten(full); got != want {
			t.Errorf("Shorten(%q) = %q, want %q", full, got, want)
		}
	}
}

// A blank vendor column is worse than a verbose one, so stripping must never
// consume the whole name.
func TestShortenNeverEmptiesAName(t *testing.T) {
	for _, name := range []string{"Technologies", "Co., Ltd", "Inc.", "GmbH"} {
		if got := Shorten(name); got == "" {
			t.Errorf("Shorten(%q) returned empty", name)
		}
	}
}

func TestShortenLeavesCleanNamesAlone(t *testing.T) {
	for _, name := range []string{"Ubiquiti Networks", "Sonos", "Espressif"} {
		if got := Shorten(name); got != name {
			t.Errorf("Shorten(%q) = %q, want it unchanged", name, got)
		}
	}
}

func TestShortenHandlesEmptyAndWhitespace(t *testing.T) {
	if got := Shorten(""); got != "" {
		t.Errorf("Shorten(\"\") = %q", got)
	}
	if got := Shorten("   "); got != "" {
		t.Errorf("Shorten(whitespace) = %q", got)
	}
}
