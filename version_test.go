package main

import "testing"

func TestResolveVersionPrefersLinkedValue(t *testing.T) {
	if got := resolveVersion("v1.2.3", "v0.0.1"); got != "v1.2.3" {
		t.Fatalf("linked version ignored: %q", got)
	}
}

func TestResolveVersionFallsBackToBuildInfo(t *testing.T) {
	if got := resolveVersion("dev", "v0.1.0"); got != "v0.1.0" {
		t.Fatalf("build info version ignored: %q", got)
	}
}

func TestResolveVersionIgnoresUninformativeBuildInfo(t *testing.T) {
	cases := []struct {
		name      string
		buildInfo string
	}{
		{"untagged build", "(devel)"},
		{"no build info", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveVersion("dev", tc.buildInfo); got != "dev" {
				t.Fatalf("expected dev, got %q", got)
			}
		})
	}
}

func TestResolveVersionFallsBackWhenLinkedIsEmpty(t *testing.T) {
	if got := resolveVersion("", ""); got != "dev" {
		t.Fatalf("expected dev, got %q", got)
	}
}
