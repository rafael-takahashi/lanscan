package oui

import "strings"

// corporateSuffixes are the legal-entity and generic-industry words the IEEE
// registry carries. They are pure noise in a table column: every vendor has
// them, so they distinguish nothing while consuming most of the width.
var corporateSuffixes = map[string]bool{
	"co": true, "co.": true, "corp": true, "corp.": true,
	"corporation": true, "corporate": true, "company": true,
	"inc": true, "inc.": true, "incorporated": true, "incorporation": true,
	"ltd": true, "ltd.": true, "limited": true, "llc": true, "l.l.c.": true,
	"gmbh": true, "ag": true, "plc": true, "s.a.": true, "sa": true,
	"b.v.": true, "bv": true, "n.v.": true, "nv": true, "oy": true,
	"ab": true, "as": true, "kg": true, "pvt": true, "pte": true,
	"sas": true, "srl": true, "spa": true,
	"technologies": true, "technology": true, "technologie": true,
	"electronics": true, "electronic": true,
}

// Shorten trims a registry vendor name down to the part that identifies the
// manufacturer. "Huawei Technologies Co.,Ltd" becomes "Huawei".
//
// It never returns empty: a name made entirely of suffix words is left alone,
// because a blank vendor column is worse than a verbose one.
func Shorten(vendor string) string {
	trimmed := strings.TrimSpace(vendor)
	if trimmed == "" {
		return ""
	}
	// Registry names put the entity form after a comma: "Apple, Inc.".
	if comma := strings.Index(trimmed, ","); comma > 0 {
		trimmed = trimmed[:comma]
	}
	words := strings.Fields(trimmed)
	kept := dropTrailingSuffixes(words)
	if len(kept) == 0 {
		return strings.TrimSpace(trimmed)
	}
	return strings.Join(kept, " ")
}

func dropTrailingSuffixes(words []string) []string {
	for len(words) > 0 && isCorporateSuffix(words[len(words)-1]) {
		words = words[:len(words)-1]
	}
	return words
}

func isCorporateSuffix(word string) bool {
	return corporateSuffixes[strings.ToLower(strings.Trim(word, ".,"))] ||
		corporateSuffixes[strings.ToLower(word)]
}
