package main

import "runtime/debug"

// version is injected by the Makefile's -ldflags for local and release builds.
var version = "dev"

// `go install module@vX.Y.Z` builds without our linker flags, so for those
// binaries the only version available is the tag the module proxy stamped
// into the build info.
func init() { version = resolveVersion(version, moduleVersion()) }

func resolveVersion(linked, buildInfo string) string {
	if linked != "" && linked != "dev" {
		return linked
	}
	// The toolchain reports "(devel)" for builds outside a tagged module,
	// which is no more informative than our own default.
	if buildInfo != "" && buildInfo != "(devel)" {
		return buildInfo
	}
	return "dev"
}

func moduleVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return info.Main.Version
}
